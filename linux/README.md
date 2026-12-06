<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# Comparing with Linux

`isokit.py` records what Linux's isofs driver returns for ISO 9660 images
and damaged variants. `compare` reads the same inputs with go-iso9660 and
reports differences.

## Recording what Linux shows

Use a dedicated Linux VM with root access, loop devices and isofs support.
The recorder clears the kernel log before each mount. Install Python 3,
coreutils, util-linux and xorriso. From the `linux` directory, run these
commands as root with a fresh `images` directory and a new or empty
`results` directory.

```
python3 -I isokit.py build images
python3 -I isokit.py corrupt images
python3 -I isokit.py run images results
```

`build` creates images with Rock Ridge, Joliet, both or neither, with Rock
Ridge 1.10 and 1.12 and relocated directories, hard links, xorriso's ACL and
xattr entries and zisofs of each block size, and one with a partition
offset. As root it adds device files and other owners. `build --big` also
makes an image of a file of more than 4 GiB in sections, which takes as much
disk space.

`corrupt` writes reproducible variants to `images/variants.json`, up to 25
per kind per image by default. The kinds damage directory records, System
Use entries, Rock Ridge fields, zisofs headers and block pointers and volume
descriptors, flip bytes, cut the image short and join records into files of
several sections. Place your own images in `images` before `run`. `corrupt`
makes variants only of images with an `.iso` extension that are there
before it runs, and of none over 1 GiB, which `run` records as they are.
Avoid the names `info` and `info.iso`, which collide with the recording
manifest.

`run` checks that it can mount a valid image, then mounts each input with
`ro,loop,iocharset=utf8`, which leaves all else at isofs's defaults. It
applies each variant to a temporary copy. Use `--no-variants` to record only
original images.

Each result records `statx` metadata, entry order, file hashes, symlink
targets and errors. For up to 200 entries of each input, it also looks up
other spellings of the name, such as in upper case or with a version.
Hashes cover up to the first 64 MiB of each file, and of a longer file, its
last MiB too. Walks are capped at 50,000 entries, 32 levels and 10 minutes.
A completed recording has a `results/info.json` manifest with the kernel
version, inputs and their hashes.

## Comparing

From the repository root, build and run the comparator. It needs no root
access or mounts.

```
make compare
build/compare linux/images linux/results > differences.txt
```

The comparator checks the recording's input hashes and prints up to eight
differences per input, followed by totals. To compare selected inputs, add
their manifest names after the directory arguments. Mount timeouts and
mount failures without an isofs message in the kernel log count as setup
failures. Paths that aren't valid UTF-8 are counted, not compared, as
`fs.FS` takes none. Each image is read to a whole number of 512 byte
sectors, as the loop device leaves out the rest.

go-iso9660 follows the isofs of Linux 7.4. Linux 7.3 reads the records of
a file's sections without checking them, and takes records that run into
the next block there. A recording of Linux 7.3 shows these as differences
where such records are damaged.

These differences from Linux, of the main README, are counted apart rather
than as differences.

- Linux's readdir fails with `EIO` at a name that is empty or has a slash,
  where the kernel logs no damaged record. go-iso9660 leaves the name out.
- Linux ends a listing without an error at the end of the image.
  go-iso9660 returns `io.ErrUnexpectedEOF` there.
- Linux lists a directory inside itself without end, and a lookup through
  it fails with `ELOOP`. go-iso9660 refuses it.
- Linux shows an owner or group of 4294967295 as 65534, and doesn't let
  root override the permissions of a file of such an owner.
- Linux reads zeros past the end of the image, where go-iso9660 returns
  `io.ErrUnexpectedEOF`, and the comparator checks that the rest of what
  Linux read is zeros.

## Checks

Use `ruff check`, `ruff format --check` and `ty check` for `isokit.py`.
`make test` and `make vet` at the top of the repository also cover the
comparator.
