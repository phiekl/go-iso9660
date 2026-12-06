// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pxy.se/go/iso9660"
)

const bs = 2048

// date is the time of every record of newImage.
var date = time.Date(2025, 3, 4, 5, 6, 7, 0, time.UTC)

func both32(b []byte, v uint32) {
	binary.LittleEndian.PutUint32(b, v)
	binary.BigEndian.PutUint32(b[4:], v)
}

// record returns a directory record of name, of extent, size and flags.
func record(name string, extent, size uint32, flags byte) []byte {
	n := 33 + len(name)
	n += n & 1
	r := make([]byte, n)
	r[0] = byte(n)
	both32(r[2:], extent)
	both32(r[10:], size)
	copy(r[18:], []byte{125, 3, 4, 5, 6, 7, 0})
	r[25] = flags
	r[28], r[31] = 1, 1
	r[32] = byte(len(name))
	copy(r[33:], name)
	return r
}

// newImage returns an image of no extensions of a root of a directory D
// and files F.TXT and _.TXT of "abc", the root's records at block 18, D's
// at 19 and the files' data at 20. _.TXT is last in the directory but
// first by name.
func newImage() []byte {
	b := make([]byte, 21*bs)
	pvd := b[16*bs:]
	copy(pvd, "\x01CD001\x01")
	both32(pvd[80:], 21)
	binary.LittleEndian.PutUint16(pvd[128:], bs)
	binary.BigEndian.PutUint16(pvd[130:], bs)
	copy(pvd[156:], record("\x00", 18, bs, 2))
	pvd[881] = 1
	copy(b[17*bs:], "\xffCD001\x01")
	root := slices.Concat(record("\x00", 18, bs, 2), record("\x01", 18, bs, 2),
		record("D", 19, bs, 2), record("F.TXT;1", 20, 3, 0), record("_.TXT;1", 20, 3, 0))
	copy(b[18*bs:], root)
	copy(b[19*bs:], slices.Concat(record("\x00", 19, bs, 2), record("\x01", 18, bs, 2)))
	copy(b[20*bs:], "abc")
	return b
}

func hexName(s string) string { return hex.EncodeToString([]byte(s)) }

// linux returns what Linux shows of newImage.
func linux() *result {
	t := json.Number(strconv.FormatInt(date.UnixNano(), 10))
	st := func(mode uint32, size int64, ino uint64) *statx {
		return &statx{Mode: mode, Size: size, Nlink: 1, Ino: ino, Mtime: t, Atime: t, Ctime: t}
	}
	sum := sha256.Sum256([]byte("abc"))
	ino := func(n uint64) *uint64 { return &n }
	return &result{Entries: []entry{
		{Path: "", Statx: st(0o40555, bs, 18<<6),
			Children: []string{hexName("d"), hexName("f.txt"), hexName("_.txt")}},
		// Of the lookups in the root, the version is no part of a name
		// Linux lists, and the name of another entry finds it.
		{Path: hexName("d"), Statx: st(0o40555, bs, 19<<6), Children: []string{},
			Lookups: map[string]lookup{
				hexName("D"):     {Error: "ENOENT"},
				hexName("f.txt"): {Ino: ino(18<<6 | 102>>5)},
			}},
		{Path: hexName("f.txt"), Statx: st(0o100555, 3, 18<<6|102>>5),
			Read: &read{Bytes: 3, Sha256: hex.EncodeToString(sum[:])},
			Lookups: map[string]lookup{
				hexName("F.TXT"):   {Error: "ENOENT"},
				hexName("f.txt;1"): {Error: "ENOENT"},
			}},
	}}
}

// run compares res of newImage, returning the counts of each kind of
// difference or agreement.
func run(t *testing.T, res *result) map[string]int {
	t.Helper()
	return runOn(t, newImage(), res)
}

// runOn compares res of img.
func runOn(t *testing.T, img []byte, res *result) map[string]int {
	t.Helper()
	clear(counts)
	clear(variantKinds)
	clear(examples)
	stdout := os.Stdout
	devnull, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = devnull
	defer func() { os.Stdout = stdout; devnull.Close() }()
	compare("test", bytes.NewReader(img), res)
	return maps.Clone(counts)
}

// TestCompare checks that what Linux shows of an image is taken as what
// go-iso9660 reads, and that each field told apart is a difference.
func TestCompare(t *testing.T) {
	agree := run(t, linux())
	for k := range agree {
		if variantKinds[k] > 0 {
			t.Errorf("difference %q of the same: %s", k, examples[k])
		}
	}
	if agree["readlink: same"] != 0 || agree["lookup: same entry"] != 1 || agree["lookup: both fail alike"] != 3 {
		t.Errorf("counts %v", agree)
	}
	for _, c := range []struct {
		kind   string
		change func(r *result)
	}{
		{"mode", func(r *result) { r.Entries[2].Statx.Mode = 0o100444 }},
		{"size", func(r *result) { r.Entries[2].Statx.Size = 4 }},
		{"nlink", func(r *result) { r.Entries[0].Statx.Nlink = 2 }},
		{"uid", func(r *result) { r.Entries[1].Statx.UID = 1 }},
		{"gid", func(r *result) { r.Entries[1].Statx.GID = 1 }},
		{"ino", func(r *result) { r.Entries[1].Statx.Ino = 1 }},
		{"mtime", func(r *result) { r.Entries[2].Statx.Mtime = "0" }},
		// Past int64, as of a damaged date.
		{"atime", func(r *result) { r.Entries[2].Statx.Atime = "17151003508821145032704" }},
		{"ctime", func(r *result) { r.Entries[2].Statx.Ctime = "-1" }},
		{"listing", func(r *result) { r.Entries[0].Children = r.Entries[0].Children[:1] }},
		{"listing", func(r *result) { slices.Reverse(r.Entries[0].Children) }},
		{"contents", func(r *result) { r.Entries[2].Read.Sha256 = "" }},
		{"lookup: linux fails, go-iso9660 finds", func(r *result) {
			r.Entries[1].Lookups[hexName("f.txt")] = lookup{Error: "ENOENT"}
		}},
		{"lookup: other entries", func(r *result) {
			ino := uint64(1)
			r.Entries[1].Lookups[hexName("f.txt")] = lookup{Ino: &ino}
		}},
		{"lookup: go-iso9660 fails, linux finds", func(r *result) {
			ino := uint64(1)
			r.Entries[2].Lookups[hexName("F.TXT")] = lookup{Ino: &ino}
		}},
		{"stat: linux fails, go-iso9660 doesn't: EIO", func(r *result) {
			r.Entries[2] = entry{Path: hexName("f.txt"), StatError: "EIO"}
		}},
		{"stat: go-iso9660 fails, linux doesn't: file does not exist", func(r *result) {
			r.Entries[2].Path = hexName("g")
		}},
		{"read: linux fails, go-iso9660 doesn't", func(r *result) { r.Entries[2].Read.Error = "EIO" }},
		{"list: linux fails, go-iso9660 doesn't: EIO", func(r *result) {
			r.Entries[0].ListError = "EIO"
			r.KernelLog = []string{"[ 1.0] iso9660: Corrupted directory entry in block 0 of inode 1152"}
		}},
	} {
		res := linux()
		c.change(res)
		run(t, res)
		if variantKinds[c.kind] != 1 || len(variantKinds) != 1 {
			t.Errorf("%s: differences %v", c.kind, variantKinds)
		}
	}
	// Linux's readdir fails at a name go-iso9660 leaves out, after the
	// names before it, unless it logs a damaged record.
	res := linux()
	res.Entries[0].ListError = "EIO"
	res.Entries[0].Children = res.Entries[0].Children[:1]
	if got := run(t, res); len(variantKinds) != 0 || got["list: linux fails at a name go-iso9660 leaves out"] != 1 {
		t.Errorf("slash: differences %v, counts %v", variantKinds, got)
	}
	res.KernelLog = []string{"[ 1.0] iso9660: Corrupted directory entry in block 0 of inode 1152"}
	if run(t, res); variantKinds["list: linux fails, go-iso9660 doesn't: EIO"] != 1 {
		t.Errorf("damaged record: differences %v", variantKinds)
	}
}

// TestBothFail checks that reads that fail after as many bytes are alike
// only where those bytes are.
func TestBothFail(t *testing.T) {
	// Cut before the data of F.TXT.
	img := newImage()[:20*bs]
	empty := sha256.Sum256(nil)
	for _, c := range []struct {
		sum, kind string
	}{
		{hex.EncodeToString(empty[:]), ""},
		{strings.Repeat("0", 64), "read: both fail, of other contents before"},
	} {
		res := linux()
		res.Entries[2].Read = &read{Error: "EIO", Sha256: c.sum}
		got := runOn(t, img, res)
		if c.kind == "" && (len(variantKinds) != 0 || got["read: both fail alike"] != 1) {
			t.Errorf("alike: differences %v, counts %v", variantKinds, got)
		}
		if c.kind != "" && variantKinds[c.kind] != 1 {
			t.Errorf("other contents: differences %v", variantKinds)
		}
	}
}

// TestTail checks that the end of a file is compared over the range
// isokit.py read, of the file's size on Linux, where go-iso9660 has it
// longer.
func TestTail(t *testing.T) {
	data := make([]byte, 5<<20)
	for i := range data {
		data[i] = byte(i * 7)
	}
	off, size := int64(2<<20), int64(3<<20)
	sum := sha256.Sum256(data[off:size])
	for _, c := range []struct {
		change int64
		want   int
	}{{-1, 0}, {off + 5, 1}} {
		clear(variantKinds)
		d := slices.Clone(data)
		if c.change >= 0 {
			d[c.change]++
		}
		cm := &cmp{name: "test", kinds: map[string]bool{}}
		stdout := os.Stdout
		os.Stdout, _ = os.Open(os.DevNull)
		cm.tail("f", bytes.NewReader(d), &tail{Offset: off, Bytes: size - off, Sha256: hex.EncodeToString(sum[:])}, size)
		os.Stdout.Close()
		os.Stdout = stdout
		if variantKinds["tail contents"] != c.want || len(variantKinds) != c.want {
			t.Errorf("change at %d: differences %v", c.change, variantKinds)
		}
	}
}

// TestZerosAfter checks that a read Linux finished with zeros past where
// go-iso9660 failed is told from one of other contents.
func TestZerosAfter(t *testing.T) {
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	data := append([]byte("abc"), make([]byte, 5000)...)
	for _, c := range []struct {
		n     int64
		linux []byte
		want  bool
	}{
		{3, data, true},
		{3, data[:3], true},
		{2, data, false},
		{3, append([]byte("abc"), 1), false},
		{4, data[:3], false},
	} {
		h := sha256.New()
		h.Write(data[:c.n])
		r := &read{Bytes: int64(len(c.linux)), Sha256: sum(c.linux)}
		if got := zerosAfter(h, c.n, r); got != c.want {
			t.Errorf("%d of %d: %v", c.n, len(c.linux), got)
		}
	}
}

// TestMountFailures checks that a mount that fails is compared only where
// isofs refused the image.
func TestMountFailures(t *testing.T) {
	msg := "mount: wrong fs type"
	for _, c := range []struct {
		status int
		log    []string
		img    []byte
		kind   string
	}{
		{32, []string{"[ 1.0] ISOFS: Unable to identify CD-ROM format."}, make([]byte, 40*bs), ""},
		{32, []string{"[ 1.0] isofs_fill_super: get root inode failed"}, newImage(), "mount: linux fails, go-iso9660 opens"},
		{32, nil, newImage(), "linux mount setup fails"},
		{124, []string{"[ 1.0] ISOFS: Unable to identify CD-ROM format."}, newImage(), "linux mount setup fails"},
		{1, []string{"[ 1.0] loop0: detected capacity change from 0 to 42"}, newImage(), "linux mount setup fails"},
	} {
		clear(variantKinds)
		clear(counts)
		res := &result{MountError: &msg, MountStatus: c.status, KernelLog: c.log}
		stdout := os.Stdout
		os.Stdout, _ = os.Open(os.DevNull)
		compare("test", bytes.NewReader(c.img), res)
		os.Stdout.Close()
		os.Stdout = stdout
		if c.kind == "" {
			if len(variantKinds) != 0 || counts["both refuse"] != 1 {
				t.Errorf("status %d, log %q: %v", c.status, c.log, variantKinds)
			}
		} else if variantKinds[c.kind] != 1 {
			t.Errorf("status %d, log %q: %v, want %s", c.status, c.log, variantKinds, c.kind)
		}
	}
}

// TestErrnoOf checks the errors of go-iso9660 are taken as Linux's.
func TestErrnoOf(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&fs.PathError{Op: "stat", Path: "x", Err: fs.ErrNotExist}, "ENOENT"},
		{fmt.Errorf("x: %w", iso9660.ErrCorrupt), "EIO"},
		{io.ErrUnexpectedEOF, "EIO"},
		{&fs.PathError{Op: "stat", Path: "x", Err: iso9660.ErrLoop}, "ELOOP"},
		{&fs.PathError{Op: "stat", Path: "x", Err: errors.New("not a directory")}, "ENOTDIR"},
		{errors.New("other 12"), "other N"},
	} {
		if got := errnoOf(c.err); got != c.want {
			t.Errorf("%v: %s, want %s", c.err, got, c.want)
		}
	}
}

// TestReadRecording checks that only what a finished run recorded, of
// images and variants as they were, is compared.
func TestReadRecording(t *testing.T) {
	sum := func(b []byte) string {
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	img := newImage()
	variants := []byte(`[{"name": "a.flip.0", "base": "a.iso", "writes": [[32768, "02"]], "cut": 40000}]`)
	setup := func(t *testing.T, info map[string]any) (string, string) {
		dir := t.TempDir()
		images, results := filepath.Join(dir, "images"), filepath.Join(dir, "results")
		for _, d := range []string{images, results} {
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		write := func(path string, b []byte) {
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		write(filepath.Join(images, "a.iso"), img)
		write(filepath.Join(images, "variants.json"), variants)
		// A recording of an earlier run, which compare must not take.
		write(filepath.Join(results, "a.flip.1.json"), []byte("{}"))
		b, err := json.Marshal(info)
		if err != nil {
			t.Fatal(err)
		}
		write(filepath.Join(results, "info.json"), b)
		return images, results
	}
	good := func() map[string]any {
		return map[string]any{
			"finished":        "2026-12-07T00:00:00Z",
			"images":          map[string]any{"a": map[string]string{"file": "a.iso", "sha256": sum(img)}},
			"variants":        []string{"a.flip.0"},
			"variants_sha256": sum(variants),
		}
	}

	r, err := readRecording(setup(t, good()))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"a", "a.flip.0"}; !slices.Equal(r.names, want) {
		t.Errorf("names %q, want %q", r.names, want)
	}
	f, err := r.open("a.iso")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// The variant's write and cut apply.
	_, v, _ := r.image("a.flip.0")
	p := &patched{r: f, size: *v.Cut}
	if p.writes, err = patches(v); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 8)
	if n, err := p.ReadAt(b, 32766); n != 8 || err != nil || b[2] != 2 {
		t.Errorf("patched read %x, %d, %v", b, n, err)
	}
	if n, err := p.ReadAt(b, 39996); n != 4 || err != io.EOF {
		t.Errorf("cut read %d, %v", n, err)
	}

	for _, c := range []struct {
		what   string
		change func(map[string]any)
		want   string
	}{
		{"unfinished", func(m map[string]any) { delete(m, "finished") }, "didn't finish"},
		{"other variants", func(m map[string]any) { m["variants_sha256"] = sum(nil) }, "isn't the one"},
		{"unknown variant", func(m map[string]any) { m["variants"] = []string{"a.flip.1"} }, "no variant"},
		{"image of info", func(m map[string]any) {
			m["images"] = map[string]any{"info": map[string]string{"file": "info.iso", "sha256": sum(img)}}
		}, "info.json"},
	} {
		info := good()
		c.change(info)
		if _, err := readRecording(setup(t, info)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error of %q", c.what, err, c.want)
		}
	}

	info := good()
	info["images"] = map[string]any{"a": map[string]string{"file": "a.iso", "sha256": sum(nil)}}
	r, err = readRecording(setup(t, info))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.open("a.iso"); err == nil || !strings.Contains(err.Error(), "isn't the image") {
		t.Errorf("changed image: %v, want an error", err)
	}
}
