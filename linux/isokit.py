#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Philip Eklöf
#
# SPDX-License-Identifier: MIT
"""Record how Linux's isofs reads ISO 9660 images, to compare go-iso9660
with.

  isokit.py build IMAGES      make base images with xorriso
  isokit.py corrupt IMAGES    describe damaged variants of the base images
                              in IMAGES/variants.json
  isokit.py run IMAGES OUT    as root, mount each image and variant read
                              only and record what Linux shows in OUT
  isokit.py dump DIR FILE     record a mounted tree, as run does

Run it with python3 -I.
"""

import argparse
import ctypes
import errno
import hashlib
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time

# The options every image is mounted with. Joliet names are given in
# UTF-8, whatever the kernel's default character set, and all else is
# isofs's default.
MOUNT_OPTIONS = "ro,loop,iocharset=utf8"

# Limits of a walk, as a damaged directory may be listed without end.
MAX_DEPTH = 32
MAX_ENTRIES = 50000
READ_CAP = 64 << 20
# How much of the end of a file longer than READ_CAP is hashed too, as of
# the sections of a file of more than 4 GiB.
TAIL = 1 << 20
# How many entries of an image have other spellings of their names
# looked up.
LOOKUPS = 200
DUMP_TIMEOUT = 600

ENV = dict(os.environ, TZ="UTC", LC_ALL="C.UTF-8")

BLOCK = 2048


def run(*args, check=True, **kw):
    return subprocess.run(args, check=check, env=ENV, **kw)


def data(n, seed):
    """Returns n bytes made from seed, the same each time."""
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(f"{seed}/{i}".encode()).digest()
        i += 1
    return bytes(out[:n])


def compressible(n, seed):
    """Returns n bytes of text made from seed, which zisofs compresses."""
    words = [w.encode() for w in ["iso", "9660", "rock", "ridge", "joliet", "\n"]]
    rng = random.Random(seed)
    out = bytearray()
    while len(out) < n:
        out += rng.choice(words) + b" "
    return bytes(out[:n])


# The modification times files get, in turn: the epoch, a leap day, an
# odd second, a late one and one before 1970.
TIMES = [0, 951868799, 1741064769, 4102444798, -86400 * 365]


def make_tree(root):
    """Makes the tree the images are made of in root, with special files
    and other owners only as root."""
    files = {
        "README.TXT": 22,
        "readme2.txt": 30,
        "MiXeD.Txt": 10,
        "Long file name with spaces.txt": 100,
        "smörgåsbord.txt": 1,
        "日本語.txt": 2,
        "emoji 🦀.txt": 3,
        "a.b.c.d": 4,
        "noext": 2047,
        "UPPER.lower": 2048,
        ".dotted": 2049,
        "semi;colon": 5,
        "trailing.": 6,
        "x" * 200 + ".txt": 4095,
        "y" * 70 + ".txt": 7,
        "empty": 0,
        "page": 4096,
        "odd": 65537,
        "big.bin": 3 << 20,
        "dir/sub/deeper/deepest/file.txt": 7,
        "dir/sub/other.txt": 8,
        "same/name.txt": 9,
        "same/NAME.TXT": 10,
        "same/name.txt.": 11,
        "deep/1/2/3/4/5/6/7/8/9/10/leaf.txt": 12,
        "deep/1/2/3/4/5/6/7/8/9/10/11/12/leaf.txt": 13,
    }
    for i in range(300):
        files[f"many/file-{i:03d}.txt"] = i
    os.makedirs(os.path.join(root, "emptydir"))
    for i, (name, size) in enumerate(sorted(files.items())):
        p = os.path.join(root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data(size, name))
        t = TIMES[i % len(TIMES)]
        os.utime(p, (t, t))
    comp = os.path.join(root, "compressible")
    os.makedirs(comp)
    for name, size in [
        ("tiny", 100),
        ("page", 4096),
        ("block", 32768),
        ("blocks", 32768 * 5 + 1),
        ("large", 1 << 20),
    ]:
        with open(os.path.join(comp, name), "wb") as f:
            f.write(compressible(size, name))
    with open(os.path.join(comp, "random"), "wb") as f:
        f.write(data(100000, "compressible/random"))
    links = {
        "link-rel": "dir/sub/other.txt",
        "link-abs": "/README.TXT",
        "link-dir": "dir/sub",
        "link-dots": "./dir/../dir/sub/./other.txt",
        "link-dangling": "nowhere",
        "link-long": "/".join(["c" * 100] * 6),
        "link-loop": "link-loop",
        "dir/sub/up": "../../README.TXT",
    }
    for name, target in links.items():
        os.symlink(target, os.path.join(root, name))
    os.link(os.path.join(root, "README.TXT"), os.path.join(root, "hardlink"))
    os.link(os.path.join(root, "README.TXT"), os.path.join(root, "dir", "hardlink"))
    os.mkfifo(os.path.join(root, "fifo"))
    for name, mode in [
        ("setuid", 0o4755),
        ("sticky-dir", 0o1777),
        ("private", 0o600),
        ("none", 0o000),
    ]:
        p = os.path.join(root, name)
        if name.endswith("-dir"):
            os.mkdir(p)
        else:
            with open(p, "wb") as f:
                f.write(data(3, name))
        if os.geteuid() != 0:
            # xorriso can't read a file of no permissions but as root, and
            # some sandboxes refuse the setuid bit.
            mode = mode & 0o1777 or 0o400
        os.chmod(p, mode)
    if os.geteuid() == 0:
        os.mknod(os.path.join(root, "null"), 0o20666, os.makedev(1, 3))
        os.mknod(os.path.join(root, "loop7"), 0o60660, os.makedev(7, 7))
        os.mknod(os.path.join(root, "bigdev"), 0o20600, os.makedev(259, 70000))
        os.chown(os.path.join(root, "private"), 1000, 1000)
        os.chown(os.path.join(root, "dir"), 65534, 100, follow_symlinks=False)
        os.chown(os.path.join(root, "link-rel"), 4000, 4001, follow_symlinks=False)


# The images build makes, of xorriso's commands after the tree is mapped.
ZISOFS = ["-set_filter_r", "--zisofs", "/compressible", "--"]
CONFIGS = [
    ("rr-joliet", ["-joliet", "on"]),
    ("rr", []),
    # xorriso writes Rock Ridge 1.10 by default, and 1.12 with new_rr.
    ("rr-new", ["-compliance", "new_rr"]),
    # Directories deeper than 8 levels relocated, by Rock Ridge's CL, PL
    # and RE entries, to the root and to a directory of their own.
    ("rr-relocated", ["-compliance", "deep_paths_off"]),
    (
        "rr-relocated-dir",
        ["-compliance", "deep_paths_off", "-rr_reloc_dir", "rr_moved"],
    ),
    ("rr-hardlinks", ["-hardlinks", "on"]),
    ("rr-aaip", ["-acl", "on", "-xattr", "on"]),
    ("joliet", ["-rockridge", "off", "-joliet", "on"]),
    (
        "joliet-long",
        [
            "-rockridge",
            "off",
            "-joliet",
            "on",
            "-compliance",
            "joliet_long_names:joliet_long_paths",
        ],
    ),
    ("plain", ["-rockridge", "off"]),
    (
        "plain-level3",
        ["-rockridge", "off", "-compliance", "iso_9660_level=3:no_force_dots"],
    ),
    (
        "plain-relaxed",
        [
            "-rockridge",
            "off",
            "-compliance",
            "omit_version:only_iso_version:lowercase:full_ascii:allow_dir_id_ext",
        ],
    ),
    ("zisofs", ["-zisofs", "default", *ZISOFS]),
    ("zisofs-64k", ["-zisofs", "block_size=64k", *ZISOFS]),
    ("zisofs-128k", ["-zisofs", "block_size=128k", *ZISOFS]),
    ("zisofs-joliet", ["-joliet", "on", "-zisofs", "default", *ZISOFS]),
    (
        "partition-offset",
        ["-joliet", "on", "-boot_image", "any", "partition_offset=16"],
    ),
]


def build(images, big):
    os.makedirs(images, exist_ok=True)
    configs = list(CONFIGS)
    if big:
        configs.append(("level3-sections", ["-compliance", "iso_9660_level=3"]))
    with tempfile.TemporaryDirectory() as tmp:
        tree = os.path.join(tmp, "tree")
        make_tree(tree)
        for name, args in configs:
            img = os.path.join(images, name + ".iso")
            if os.path.exists(img):
                sys.exit(f"{img} exists, and build makes it: move it away first")
            src = tree
            if name == "level3-sections":
                # A file of more than 4 GiB, recorded in sections, of
                # holes but for its ends.
                src = os.path.join(tmp, "sections")
                os.mkdir(src)
                with open(os.path.join(src, "huge"), "wb") as f:
                    f.write(data(1 << 20, "huge/head"))
                    f.seek((4 << 30) + (5 << 20))
                    f.write(data(1 << 20, "huge/tail"))
            x = run(
                "xorriso",
                "-no_rc",
                "-outdev",
                img,
                "-volid",
                "TEST",
                "-map",
                src,
                "/",
                *args,
                check=False,
                capture_output=True,
                text=True,
                errors="replace",
            )
            if x.returncode != 0:
                sys.exit(f"xorriso failed of {name}:\n{x.stderr}")
            print(img)


def le16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def le32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def both16(v):
    return struct.pack("<H", v & 0xFFFF) + struct.pack(">H", v & 0xFFFF)


def both32(v):
    return struct.pack("<I", v & 0xFFFFFFFF) + struct.pack(">I", v & 0xFFFFFFFF)


class Image:
    """What corrupt finds of an image: its volume descriptors, the records of
    its directories, their System Use entries, and the data of zisofs
    files."""

    def __init__(self, b):
        self.b = b
        self.descriptors = []
        self.records = []
        self.dirs = []
        self.entries = []
        self.zisofs = []
        self.bs = BLOCK
        roots = []
        for i in range(16, 64):
            off = i * BLOCK
            if off + BLOCK > len(b) or b[off + 1 : off + 6] != b"CD001":
                break
            self.descriptors.append(off)
            typ = b[off]
            if typ == 255:
                break
            if typ in (1, 2):
                if typ == 1:
                    self.bs = le16(b, off + 128) or BLOCK
                roots.append(off + 156)
        seen = set()
        for i, root in enumerate(roots):
            self.walk(le32(b, root + 2), le32(b, root + 10), seen, i == 0)

    def walk(self, extent, size, seen, rock):
        """Records the records of the directory at extent and those under it,
        of their System Use entries where rock."""
        todo = [(extent, size)]
        while todo and len(self.records) < 100000:
            extent, size = todo.pop()
            if extent in seen or size > 16 << 20:
                continue
            seen.add(extent)
            start = extent * self.bs
            self.dirs.append((start, size))
            end = min(start + size, len(self.b))
            off = start
            while off < end:
                n = self.b[off]
                if n == 0:
                    off = (off // self.bs + 1) * self.bs
                    continue
                if n < 34 or off + n > end:
                    break
                nl = self.b[off + 32]
                self.records.append(off)
                if rock:
                    su = off + 33 + nl + (1 - nl % 2)
                    self.susp(su, off + n, 0)
                flags = self.b[off + 25]
                name = self.b[off + 33 : off + 33 + nl]
                if flags & 2 and name not in (b"\x00", b"\x01"):
                    todo.append((le32(self.b, off + 2), le32(self.b, off + 10)))
                off += n

    def susp(self, start, end, depth):
        """Records the System Use entries from start to end, and those of the
        continuation areas they point to."""
        off = start
        while end - off >= 4 and depth < 8:
            sig = bytes(self.b[off : off + 2])
            n = self.b[off + 2]
            if n < 4 or off + n > end:
                break
            self.entries.append((off, sig, n))
            if sig == b"CE" and n >= 28:
                at = le32(self.b, off + 4) * self.bs + le32(self.b, off + 12)
                length = le32(self.b, off + 20)
                if at + length <= len(self.b) and length < BLOCK:
                    self.susp(at, at + length, depth + 1)
            if sig == b"ZF" and n >= 16:
                rec = self.record_of(off)
                if rec is not None:
                    self.zisofs.append(le32(self.b, rec + 2) * self.bs)
            off += n

    def record_of(self, off):
        """Returns the record whose System Use area holds off, if any."""
        for r in reversed(self.records):
            if r <= off < r + self.b[r]:
                return r
        return None


def pick_entry(rng, img, sigs):
    out = [e for e in img.entries if e[1] in sigs]
    return rng.choice(out) if out else None


def variant(rng, img, kind):
    """Returns a damaged variant of the image of kind, as its writes, of
    offsets and bytes, and the size it is cut to, or None."""
    b = img.b
    writes, cut = [], None
    recs = img.records
    if kind == "record" and recs:
        for _ in range(rng.randint(1, 2)):
            off = rng.choice(recs)
            n, nl = b[off], b[off + 32]
            field = rng.choice(
                [
                    "extent",
                    "size",
                    "flags",
                    "xattr",
                    "length",
                    "namelen",
                    "interleave",
                    "date",
                    "name",
                ]
            )
            if field == "extent":
                v = rng.choice(
                    [
                        0,
                        1,
                        16,
                        len(b) // img.bs,
                        len(b) // img.bs + 10,
                        rng.choice(img.dirs)[0] // img.bs,
                        0xFFFFFFFF,
                        rng.randrange(len(b) // img.bs + 1),
                    ]
                )
                writes.append((off + 2, both32(v)))
            elif field == "size":
                old = le32(b, off + 10)
                v = rng.choice(
                    [
                        0,
                        1,
                        old + 1,
                        max(old - 1, 0),
                        old + img.bs,
                        old * 3,
                        0xFFFFFFFF,
                        rng.randrange(1 << 32),
                    ]
                )
                writes.append((off + 10, both32(v)))
            elif field == "flags":
                writes.append(
                    (
                        off + 25,
                        bytes(
                            [
                                rng.choice(
                                    [
                                        b[off + 25] ^ 0x02,
                                        b[off + 25] ^ 0x80,
                                        b[off + 25] ^ 0x01,
                                        b[off + 25] ^ 0x04,
                                        b[off + 25] ^ 0x08,
                                        rng.randrange(256),
                                    ]
                                )
                            ]
                        ),
                    )
                )
            elif field == "xattr":
                writes.append((off + 1, bytes([rng.choice([1, 2, 255])])))
            elif field == "length":
                writes.append(
                    (off, bytes([rng.choice([0, 1, 33, 34, 33 + nl, n + 1, 255])]))
                )
            elif field == "namelen":
                writes.append(
                    (off + 32, bytes([rng.choice([0, 1, n - 33, n - 32, 255])]))
                )
            elif field == "interleave":
                writes.append((off + 26, bytes([rng.randrange(1, 256), 1])))
            elif field == "date":
                writes.append(
                    (
                        off + 18,
                        rng.choice(
                            [
                                bytes(7),
                                b"\xff" * 7,
                                bytes([70, 1, 1, 0, 0, 0, 53]),
                                bytes([255, 13, 32, 24, 60, 60, 0x80]),
                                bytes(rng.randrange(256) for _ in range(7)),
                            ]
                        ),
                    )
                )
            elif nl > 0:
                at = off + 33 + rng.randrange(nl)
                writes.append((at, bytes([rng.choice([0, ord("/"), ord(";"), 0xFF])])))
    elif kind == "susp" and img.entries:
        for _ in range(rng.randint(1, 2)):
            off, sig, n = rng.choice(img.entries)
            field = rng.choice(["length", "sig", "version", "body", "body"])
            if field == "length":
                writes.append(
                    (off + 2, bytes([rng.choice([0, 3, 4, 5, n - 1, n + 1, 255])]))
                )
            elif field == "sig":
                writes.append(
                    (
                        off,
                        rng.choice(
                            [
                                b"CE",
                                b"NM",
                                b"SL",
                                b"PX",
                                b"RE",
                                b"CL",
                                b"PL",
                                b"ST",
                                b"ZF",
                                b"\x00\x00",
                            ]
                        ),
                    )
                )
            elif field == "version":
                writes.append((off + 3, bytes([rng.choice([0, 2, 255])])))
            else:
                writes += susp_body(rng, img, off, sig, n)
    elif kind == "rock":
        # The fields of the entries Linux reads.
        for _ in range(rng.randint(1, 2)):
            e = pick_entry(
                rng,
                img,
                {
                    b"PX",
                    b"PN",
                    b"NM",
                    b"SL",
                    b"TF",
                    b"CE",
                    b"RR",
                    b"SP",
                    b"CL",
                    b"PL",
                    b"RE",
                },
            )
            if e:
                writes += susp_body(rng, img, *e)
    elif kind == "sections" and recs:
        # A file's record made to say that the record after it is of its
        # next section.
        files = [
            r
            for r in recs
            if not b[r + 25] & 2 and r + b[r] < len(b) and b[r + b[r]] != 0
        ] or recs
        for _ in range(rng.randint(1, 3)):
            off = rng.choice(files)
            writes.append((off + 25, bytes([b[off + 25] | 0x80])))
    elif kind == "zisofs" and img.zisofs:
        start = rng.choice(img.zisofs)
        field = rng.choice(["magic", "size", "header", "shift", "pointer", "data"])
        if field == "magic":
            writes.append((start + rng.randrange(8), bytes([rng.randrange(256)])))
        elif field == "size":
            v = rng.choice([0, 1, le32(b, start + 8) + 1, 1 << 31, 0xFFFFFFFF])
            writes.append((start + 8, struct.pack("<I", v)))
        elif field == "header":
            writes.append((start + 12, bytes([rng.choice([0, 1, 3, 5, 255])])))
        elif field == "shift":
            writes.append(
                (start + 13, bytes([rng.choice([0, 14, 15, 16, 17, 18, 255])]))
            )
        elif field == "pointer":
            k = rng.randrange(4)
            p = start + 16 + 4 * k
            old = le32(b, p) if p + 4 <= len(b) else 0
            v = rng.choice(
                [0, old + 1, max(old - 1, 0), old + 2048, 1 << 30, 0xFFFFFFFF]
            )
            writes.append((p, struct.pack("<I", v)))
        else:
            p = start + 16 + rng.randrange(4096)
            writes.append((p, bytes([rng.randrange(256)])))
    elif kind == "flip":
        areas = [a for a in img.dirs if a[1] > 0]
        areas += [(e[0], e[2]) for e in img.entries]
        for _ in range(rng.randint(1, 8)):
            start, size = rng.choice(areas)
            at = start + rng.randrange(min(size, img.bs))
            if at < len(b):
                writes.append((at, bytes([rng.randrange(256)])))
    elif kind == "truncate":
        first_dir = min((d[0] for d in img.dirs), default=17 * BLOCK)
        cut = rng.choice(
            [
                rng.randrange(first_dir, len(b)),
                rng.randrange(first_dir // BLOCK, len(b) // BLOCK) * BLOCK,
                rng.randrange(16 * BLOCK, first_dir + 1),
                rng.randrange(first_dir, len(b)) // 512 * 512,
            ]
        )
    elif kind == "volume" and img.descriptors:
        off = rng.choice(img.descriptors)
        field = rng.choice(
            ["type", "blocksize", "root", "escape", "space", "identifier"]
        )
        if field == "type":
            writes.append((off, bytes([rng.choice([0, 1, 2, 3, 255])])))
        elif field == "blocksize":
            writes.append((off + 128, both16(rng.choice([0, 512, 1024, 4096, 2047]))))
        elif field == "root":
            sub = rng.choice([0, 2, 10, 25, 32])
            v = {
                0: bytes([rng.choice([0, 33, 255])]),
                25: bytes([rng.choice([0, 0x80, 0x82])]),
            }
            if sub in v:
                writes.append((off + 156 + sub, v[sub]))
            elif sub == 32:
                writes.append((off + 156 + sub, bytes([rng.choice([0, 2, 255])])))
            else:
                writes.append(
                    (
                        off + 156 + sub,
                        both32(
                            rng.choice(
                                [
                                    0,
                                    1,
                                    17,
                                    0xFFFFFFFF,
                                    rng.randrange(len(b) // img.bs + 1),
                                ]
                            )
                        ),
                    )
                )
        elif field == "escape":
            writes.append(
                (
                    off + 88,
                    rng.choice([b"%/@", b"%/C", b"%/E", b"%/F", b"\x00\x00\x00"]),
                )
            )
        elif field == "space":
            writes.append(
                (
                    off + 80,
                    both32(rng.choice([0, 1, 16, len(b) // img.bs // 2, 0xFFFFFFFF])),
                )
            )
        else:
            writes.append((off + 1, rng.choice([b"CD002", b"BEA01", b"CDW02"])))
    if not writes and cut is None:
        return None
    return writes, cut


def susp_body(rng, img, off, sig, n):
    """Returns writes of the fields of the System Use entry at off."""
    b = img.b
    if n <= 4:
        return []
    if sig == b"PX" and n >= 36:
        field = rng.choice(["mode", "nlink", "uid"])
        if field == "mode":
            mode = le32(b, off + 4)
            v = rng.choice(
                [0, mode & 0o7777, mode ^ 0o170000, 0o140755, 0o170000, 0xFFFFFFFF]
            )
            return [(off + 4, both32(v))]
        if field == "nlink":
            return [(off + 12, both32(rng.choice([0, 1, 2, 0xFFFFFFFF])))]
        return [(off + 20, both32(rng.choice([0, 0xFFFFFFFF, 65534])))]
    if sig == b"PN" and n >= 20:
        return [
            (
                off + 4 + rng.choice([0, 8]),
                both32(rng.choice([0, 1, 0xFFFF, 0xFFFFFFFF])),
            )
        ]
    if sig == b"NM" and n >= 5:
        flag = rng.choice([0, 1, 2, 4, 0x20, 0xFF])
        out = [(off + 4, bytes([flag]))]
        if n > 5 and rng.random() < 0.3:
            out.append(
                (
                    off + 5 + rng.randrange(n - 5),
                    bytes([rng.choice([0, ord("/"), 0xFF])]),
                )
            )
        return out
    if sig == b"SL" and n >= 5:
        at = off + 5 + rng.randrange(max(n - 5, 1))
        field = rng.choice(["flags", "component", "len", "byte"])
        if field == "flags":
            return [(off + 4, bytes([rng.choice([0, 1, 0xFF])]))]
        if field == "component" and n >= 7:
            return [(off + 5, bytes([rng.choice([0, 1, 2, 4, 8, 0x10, 0x20, 0xFF])]))]
        if field == "len" and n >= 7:
            return [(off + 6, bytes([rng.choice([0, 1, n - 7, n - 6, 255])]))]
        return [(at, bytes([rng.choice([0, ord("/"), 0xFF])]))]
    if sig == b"TF" and n >= 5:
        return [
            (
                off + 4,
                bytes([rng.choice([0, 0x7F, 0xFF, 0x80, 0x0E, b[off + 4] ^ 0x80])]),
            )
        ]
    if sig == b"CE" and n >= 28:
        block = le32(b, off + 4)
        field = rng.choice(["block", "offset", "length"])
        if field == "block":
            rec = img.record_of(off)
            own = (rec // img.bs) if rec is not None else block
            return [
                (
                    off + 4,
                    both32(
                        rng.choice([0, own, block + 1, len(b) // img.bs, 0xFFFFFFFF])
                    ),
                )
            ]
        if field == "offset":
            return [
                (
                    off + 12,
                    both32(
                        rng.choice([0, 1, img.bs - 4, img.bs, img.bs + 10, 0xFFFFFFFF])
                    ),
                )
            ]
        return [
            (off + 20, both32(rng.choice([0, 3, 4, img.bs, img.bs + 1, 0xFFFFFFFF])))
        ]
    if sig == b"RR" and n >= 5:
        return [(off + 4, bytes([rng.choice([0, 0x01, 0x04, 0x08, 0x40, 0xFF])]))]
    if sig == b"SP" and n >= 7:
        return [(off + 4 + rng.randrange(3), bytes([rng.randrange(256)]))]
    if sig in (b"CL", b"PL") and n >= 12:
        rec = img.record_of(off)
        own = (rec // img.bs) if rec is not None else 0
        target = rng.choice(
            [
                0,
                own,
                16,
                rng.choice(img.dirs)[0] // img.bs,
                len(b) // img.bs,
                0xFFFFFFFF,
            ]
        )
        return [(off + 4, both32(target))]
    if sig == b"ZF" and n >= 16:
        field = rng.choice(["alg", "header", "shift", "size"])
        if field == "alg":
            return [(off + 4, rng.choice([b"pz", b"PZ", b"\x00\x00", b"zz"]))]
        if field == "header":
            return [(off + 6, bytes([rng.choice([0, 3, 4, 5, 255])]))]
        if field == "shift":
            return [(off + 7, bytes([rng.choice([0, 14, 15, 16, 17, 18, 255])]))]
        return [(off + 8, both32(rng.choice([0, 1, 4096, 1 << 30, 0xFFFFFFFF])))]
    return [(off + 4 + rng.randrange(n - 4), bytes([rng.randrange(256)]))]


KINDS = ["record", "susp", "rock", "sections", "zisofs", "flip", "truncate", "volume"]


def corrupt(images, per_kind, seed):
    rng = random.Random(seed)
    variants = []
    for name in sorted(os.listdir(images)):
        if not name.endswith(".iso"):
            continue
        path = os.path.join(images, name)
        if os.path.getsize(path) > 1 << 30:
            # Of one of sections, its records are those of others.
            print(f"{name}: over 1 GiB, recorded as it is with no variants")
            continue
        with open(path, "rb") as f:
            b = f.read()
        img = Image(b)
        if not img.records:
            print(f"{name}: no directory records found, no variants")
            continue
        for kind in KINDS:
            for i in range(per_kind):
                v = variant(rng, img, kind)
                if v is None:
                    continue
                writes, cut = v
                variants.append(
                    {
                        "name": f"{name[:-4]}.{kind}.{i}",
                        "base": name,
                        "writes": [[off, w.hex()] for off, w in writes],
                        "cut": cut,
                    }
                )
    with open(os.path.join(images, "variants.json"), "w") as f:
        json.dump(variants, f, indent=1)
    print(f"{len(variants)} variants")


def apply(path, v):
    with open(path, "r+b") as f:
        for off, hexed in v["writes"]:
            f.seek(off)
            f.write(bytes.fromhex(hexed))
        if v["cut"] is not None:
            f.truncate(v["cut"])


# statx, for device numbers, through libc.
class StatxTimestamp(ctypes.Structure):
    _fields_ = [
        ("tv_sec", ctypes.c_int64),
        ("tv_nsec", ctypes.c_uint32),
        ("reserved", ctypes.c_int32),
    ]


class Statx(ctypes.Structure):
    _fields_ = [
        ("mask", ctypes.c_uint32),
        ("blksize", ctypes.c_uint32),
        ("attributes", ctypes.c_uint64),
        ("nlink", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("gid", ctypes.c_uint32),
        ("mode", ctypes.c_uint16),
        ("spare0", ctypes.c_uint16),
        ("ino", ctypes.c_uint64),
        ("size", ctypes.c_uint64),
        ("blocks", ctypes.c_uint64),
        ("attributes_mask", ctypes.c_uint64),
        ("atime", StatxTimestamp),
        ("btime", StatxTimestamp),
        ("ctime", StatxTimestamp),
        ("mtime", StatxTimestamp),
        ("rdev_major", ctypes.c_uint32),
        ("rdev_minor", ctypes.c_uint32),
        ("dev_major", ctypes.c_uint32),
        ("dev_minor", ctypes.c_uint32),
        ("rest", ctypes.c_uint8 * 128),
    ]


libc = ctypes.CDLL(None, use_errno=True)
libc.statx.argtypes = [
    ctypes.c_int,
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.c_uint,
    ctypes.POINTER(Statx),
]
AT_FDCWD, AT_SYMLINK_NOFOLLOW, STATX_ALL = -100, 0x100, 0xFFF


def statx(path):
    st = Statx()
    if (
        libc.statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, STATX_ALL, ctypes.byref(st))
        != 0
    ):
        return None, errno.errorcode.get(ctypes.get_errno(), str(ctypes.get_errno()))
    ns = lambda t: t.tv_sec * 1_000_000_000 + t.tv_nsec
    out = {
        "mode": st.mode,
        "size": st.size,
        "nlink": st.nlink,
        "uid": st.uid,
        "gid": st.gid,
        "ino": st.ino,
        "rdev_major": st.rdev_major,
        "rdev_minor": st.rdev_minor,
        "mtime_ns": ns(st.mtime),
        "atime_ns": ns(st.atime),
        "ctime_ns": ns(st.ctime),
    }
    if st.mask & 0x800:
        out["btime_ns"] = ns(st.btime)
    return out, None


def errname(e):
    return errno.errorcode.get(e.errno, str(e.errno)) if e.errno else type(e).__name__


def read_file(path, size):
    h = hashlib.sha256()
    n = 0
    out = {}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as e:
        return {"open_error": errname(e)}
    try:
        while n < READ_CAP:
            try:
                chunk = os.read(fd, min(1 << 20, READ_CAP - n))
            except OSError as e:
                out["error"] = errname(e)
                break
            if not chunk:
                break
            h.update(chunk)
            n += len(chunk)
        if n >= READ_CAP and size > READ_CAP:
            at = max(size - TAIL, READ_CAP)
            try:
                tail = os.pread(fd, size - at, at)
                out["tail"] = {
                    "offset": at,
                    "bytes": len(tail),
                    "sha256": hashlib.sha256(tail).hexdigest(),
                }
            except OSError as e:
                out["tail"] = {"offset": at, "error": errname(e)}
    finally:
        os.close(fd)
    out.update(bytes=n, sha256=h.hexdigest(), capped=n >= READ_CAP)
    return out


def spellings(name):
    """Returns other spellings of name, which isofs may look up as it."""
    out = []
    for s in [
        name.upper(),
        name.lower(),
        name + b".",
        name + b";1",
        name.upper() + b";1",
        name + b"..",
    ]:
        if s != name and s not in out and b"/" not in s:
            out.append(s)
    return out


def lookup(path):
    st, err = statx(path)
    if err:
        return {"error": err}
    return {"ino": st["ino"], "mode": st["mode"]}


def dump(top):
    """Returns what Linux shows of the tree at top, in directory order."""
    entries = []
    truncated = False
    stack = [(b"", 0)]
    top = os.fsencode(top)
    looked = 0
    while stack:
        rel, depth = stack.pop()
        if len(entries) >= MAX_ENTRIES:
            truncated = True
            break
        path = os.path.join(top, rel) if rel else top
        e = {"path": rel.hex(), "name": os.fsdecode(rel)}
        entries.append(e)
        st, err = statx(path)
        if err:
            e["stat_error"] = err
            continue
        e["statx"] = st
        if rel and looked < LOOKUPS:
            looked += 1
            parent, name = os.path.split(path)
            e["lookups"] = {
                s.hex(): lookup(os.path.join(parent, s)) for s in spellings(name)
            }
        kind = st["mode"] & 0o170000
        if kind == 0o100000:
            e["read"] = read_file(path, st["size"])
        elif kind == 0o120000:
            try:
                e["link"] = os.readlink(path).hex()
            except OSError as ex:
                e["link_error"] = errname(ex)
        elif kind == 0o040000:
            if depth >= MAX_DEPTH:
                e["depth_limit"] = True
                continue
            children = []
            try:
                with os.scandir(path) as it:
                    for d in it:
                        children.append(os.fsencode(d.name))
                        if len(children) >= MAX_ENTRIES:
                            e["list_limit"] = True
                            break
            except OSError as ex:
                e["list_error"] = errname(ex)
            e["children"] = [c.hex() for c in children]
            for c in reversed(children):
                stack.append((os.path.join(rel, c) if rel else c, depth + 1))
    return {"entries": entries, "truncated": truncated}


def kernel_log():
    out = subprocess.run(
        ["dmesg"], check=False, capture_output=True, text=True, errors="replace"
    ).stdout
    keys = ["isofs", "iso9660", "iso 9660", "zisofs", "rock", "loop"]
    return [l for l in out.splitlines() if any(k in l.lower() for k in keys)][-50:]


def mount_and_dump(img, out_file, mnt):
    rec = {"image": os.path.basename(img)}
    subprocess.run(["dmesg", "-C"], check=False)
    m = subprocess.run(
        ["timeout", "120", "mount", "-t", "iso9660", "-o", MOUNT_OPTIONS, img, mnt],
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
    )
    if m.returncode != 0:
        # Of a status of 124, timeout gave up. Whether Linux refused the
        # file system or the mount failed before is told by the kernel's
        # log, as isofs logs why it refuses one.
        rec["mount_error"] = m.stderr.strip()
        rec["mount_status"] = m.returncode
    else:
        try:
            d = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    os.path.abspath(__file__),
                    "dump",
                    mnt,
                    out_file + ".tree",
                ],
                check=False,
                timeout=DUMP_TIMEOUT,
                capture_output=True,
                text=True,
                errors="replace",
            )
            if d.returncode != 0:
                rec["dump_error"] = d.stderr.strip()[-2000:]
            else:
                with open(out_file + ".tree") as f:
                    rec.update(json.load(f))
        except subprocess.TimeoutExpired:
            rec["dump_error"] = "timeout"
        finally:
            if os.path.exists(out_file + ".tree"):
                os.remove(out_file + ".tree")
            if subprocess.run(["umount", mnt], check=False).returncode != 0:
                subprocess.run(["umount", "-l", mnt], check=False)
    rec["kernel_log"] = kernel_log()
    with open(out_file, "w") as f:
        json.dump(rec, f, indent=1)


def version(*args):
    # run records the tools build used, but doesn't need them.
    try:
        p = run(*args, capture_output=True, text=True, check=False)
    except FileNotFoundError:
        return ["not installed"]
    return p.stdout.splitlines()[:1]


def tiny_image(path):
    """Writes an ISO 9660 file system of an empty root directory to path,
    one Linux mounts wherever mounting works."""
    b = bytearray(20 * BLOCK)

    def record(extent, name):
        r = bytearray(34)
        r[0] = 34
        r[2:10] = both32(extent)
        r[10:18] = both32(BLOCK)
        r[25] = 2
        r[28:32] = both16(1)
        r[32] = 1
        r[33] = name
        return bytes(r)

    pvd = 16 * BLOCK
    b[pvd : pvd + 7] = b"\x01CD001\x01"
    b[pvd + 8 : pvd + 72] = b" " * 64
    b[pvd + 80 : pvd + 88] = both32(20)
    b[pvd + 120 : pvd + 124] = both16(1)
    b[pvd + 124 : pvd + 128] = both16(1)
    b[pvd + 128 : pvd + 132] = both16(BLOCK)
    b[pvd + 156 : pvd + 190] = record(18, 0)
    b[pvd + 881] = 1
    b[17 * BLOCK : 17 * BLOCK + 7] = b"\xffCD001\x01"
    b[18 * BLOCK : 18 * BLOCK + 68] = record(18, 0) + record(18, 1)
    with open(path, "wb") as f:
        f.write(b)


def check_mounting(work, mnt):
    """Exits where a valid image can't be mounted, as without loop devices
    or isofs, which every mount would fail of."""
    for module in ["loop", "isofs"]:
        try:
            run("modprobe", module, check=False, stderr=subprocess.DEVNULL)
        except FileNotFoundError:
            pass
    img = os.path.join(work, "tiny.iso")
    tiny_image(img)
    subprocess.run(["dmesg", "-C"], check=False)
    m = subprocess.run(
        ["timeout", "120", "mount", "-t", "iso9660", "-o", MOUNT_OPTIONS, img, mnt],
        check=False,
        capture_output=True,
        text=True,
        errors="replace",
    )
    if m.returncode != 0:
        log = "\n".join(kernel_log())
        sys.exit(f"can't mount a valid image with {MOUNT_OPTIONS}:\n{m.stderr}{log}")
    subprocess.run(["umount", mnt], check=True)
    os.remove(img)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def run_all(images, out, variants_too=True):
    if os.geteuid() != 0:
        sys.exit("run needs root, to mount")
    if os.path.isdir(out) and os.listdir(out):
        sys.exit(f"{out} isn't empty: record into a new directory")
    os.makedirs(out, exist_ok=True)
    os.umask(0o022)
    info = {
        "kernel": os.uname().release,
        "mount_options": MOUNT_OPTIONS,
        "xorriso": version("xorriso", "-version"),
        "started": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    # Every file but variants.json, whatever its name ends in, recorded by
    # its name without .iso.
    bases = {}
    for n in sorted(os.listdir(images)):
        if n == "variants.json" or not os.path.isfile(os.path.join(images, n)):
            continue
        stem = n.removesuffix(".iso")
        if stem == "info":
            sys.exit(f"{n} would be recorded as info.json, which run writes: rename it")
        if stem in bases:
            sys.exit(f"{n} and {bases[stem]} would be recorded by the same name")
        bases[stem] = n
    variants = []
    vpath = os.path.join(images, "variants.json")
    if variants_too and os.path.exists(vpath):
        with open(vpath) as f:
            variants = json.load(f)
        info["variants_sha256"] = sha256_file(vpath)
    for v in variants:
        if v["name"] in bases or v["name"] == "info":
            sys.exit(f"variant {v['name']} has the name of an image or of info.json")
    # Of the images as they were mounted, which compare checks it reads.
    info["images"] = {
        stem: {"file": n, "sha256": sha256_file(os.path.join(images, n))}
        for stem, n in bases.items()
    }
    mnt = tempfile.mkdtemp(prefix="isokit-mnt.")
    work = tempfile.mkdtemp(prefix="isokit-work.")
    try:
        check_mounting(work, mnt)
        for i, (stem, name) in enumerate(bases.items()):
            print(f"[{i + 1}/{len(bases)}] {name}", flush=True)
            mount_and_dump(
                os.path.join(images, name), os.path.join(out, stem + ".json"), mnt
            )
        for i, v in enumerate(variants):
            print(f"[{i + 1}/{len(variants)}] {v['name']}", flush=True)
            img = os.path.join(work, "variant.iso")
            subprocess.run(
                ["cp", "--sparse=always", os.path.join(images, v["base"]), img],
                check=True,
            )
            apply(img, v)
            mount_and_dump(img, os.path.join(out, v["name"] + ".json"), mnt)
            os.remove(img)
    finally:
        os.rmdir(mnt)
        shutil.rmtree(work)
    # Written last, as compare takes a run without it for unfinished.
    info["variants"] = [v["name"] for v in variants]
    info["finished"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open(os.path.join(out, "info.json"), "w") as f:
        json.dump(info, f, indent=1)


def main():
    p = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("images")
    b.add_argument(
        "--big",
        action="store_true",
        help="also make an image of a file of more than 4 GiB, in sections",
    )
    c = sub.add_parser("corrupt")
    c.add_argument("images")
    c.add_argument("--per-kind", type=int, default=25)
    c.add_argument("--seed", type=int, default=1)
    r = sub.add_parser("run")
    r.add_argument("images")
    r.add_argument("out")
    r.add_argument(
        "--no-variants",
        action="store_true",
        help="mount only the images, not their damaged variants",
    )
    d = sub.add_parser("dump")
    d.add_argument("dir")
    d.add_argument("file")
    a = p.parse_args()
    if a.cmd == "build":
        build(a.images, a.big)
    elif a.cmd == "corrupt":
        corrupt(a.images, a.per_kind, a.seed)
    elif a.cmd == "run":
        run_all(a.images, a.out, not a.no_variants)
    else:
        with open(a.file, "w") as f:
            json.dump(dump(a.dir), f)


if __name__ == "__main__":
    main()
