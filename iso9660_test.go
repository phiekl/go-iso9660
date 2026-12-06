// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"
)

func open(t *testing.T, img []byte) *FS {
	t.Helper()
	fsys, err := Open(bytes.NewReader(img))
	if err != nil {
		t.Fatal(err)
	}
	return fsys
}

// names returns the names of the directory name, in its order.
func names(t *testing.T, fsys *FS, name string) []string {
	t.Helper()
	f, err := fsys.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	entries, err := f.(fs.ReadDirFile).ReadDir(-1)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		out = append(out, e.Name())
	}
	return out
}

func readFile(t *testing.T, fsys fs.FS, name string) string {
	t.Helper()
	b, err := fs.ReadFile(fsys, name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func stat(t *testing.T, fsys *FS, name string) *Stat {
	t.Helper()
	info, err := fsys.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*Stat)
}

func TestRockRidge(t *testing.T) {
	when := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	long := time.Date(2023, 1, 2, 3, 4, 5, 670_000_000, time.UTC)
	root := rrRoot(
		rrFile("hello.txt", sIFREG|0o640, "hello\n"),
		&tnode{name: "DEV", su: func(*tnode) []byte {
			return cat(pxEntry(sIFCHR|0o600, 1, 0, 0), pnEntry(0, 0x0103), nmEntry(0, "null"))
		}},
		&tnode{name: "BIGDEV", su: func(*tnode) []byte {
			return cat(pxEntry(sIFBLK|0o660, 1, 0, 6), pnEntry(259, 7), nmEntry(0, "nvme"))
		}},
		&tnode{name: "FIFO", su: func(*tnode) []byte {
			return cat(pxEntry(sIFIFO|0o644, 1, 0, 0), nmEntry(0, "fifo"))
		}},
		&tnode{name: "LINK", su: func(*tnode) []byte {
			return cat(pxEntry(sIFLNK|0o777, 1, 0, 0), nmEntry(0, "link"),
				slEntry(0, slComp(4, ""), slComp(0, "d"), slComp(0, "inner")))
		}},
		&tnode{name: "ABS", su: func(*tnode) []byte {
			return cat(pxEntry(sIFLNK|0o777, 1, 0, 0), nmEntry(0, "abs"),
				slEntry(0, slComp(8, ""), slComp(0, "hello.txt")))
		}},
		&tnode{name: "TIMES", data: []byte("t"), su: func(*tnode) []byte {
			return cat(pxEntry(sIFREG|0o4755, 3, 1, 2), nmEntry(0, "times"),
				tfEntry(tfModify|tfAccess|tfAttributes, dateBytes(when, 4), dateBytes(when.Add(time.Hour), -8), dateBytes(when.Add(2*time.Hour), 0)))
		}},
		&tnode{name: "LONGT", su: func(*tnode) []byte {
			return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "longtimes"),
				tfEntry(tfCreate|tfModify|tfLongForm, longDate(long), longDate(long.Add(time.Second))))
		}},
		rrDir("d", rrFile("inner", sIFREG|0o600, "in")),
	)
	fsys := open(t, newBuilder(2048).image(root))
	if !fsys.RockRidge() || fsys.JolietLevel() != 0 || fsys.Label() != "TEST" {
		t.Errorf("RockRidge %v, JolietLevel %d, Label %q", fsys.RockRidge(), fsys.JolietLevel(), fsys.Label())
	}
	if got, want := names(t, fsys, "."), []string{"hello.txt", "null", "nvme", "fifo", "link", "abs", "times", "longtimes", "d"}; !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
	st := stat(t, fsys, "hello.txt")
	if st.UnixMode != sIFREG|0o640 || st.UID != 1000 || st.GID != 1000 || st.Size != 6 || st.Mode != 0o640 {
		t.Errorf("hello.txt: %+v", st)
	}
	if got := readFile(t, fsys, "hello.txt"); got != "hello\n" {
		t.Errorf("hello.txt %q", got)
	}
	if st := stat(t, fsys, "null"); st.Mode != fs.ModeDevice|fs.ModeCharDevice|0o600 || st.Major != 1 || st.Minor != 3 {
		t.Errorf("null: %+v", st)
	}
	if st := stat(t, fsys, "nvme"); st.Mode != fs.ModeDevice|0o660 || st.Major != 259 || st.Minor != 7 || st.GID != 6 {
		t.Errorf("nvme: %+v", st)
	}
	if st := stat(t, fsys, "fifo"); st.Mode != fs.ModeNamedPipe|0o644 {
		t.Errorf("fifo: %+v", st)
	}
	for name, want := range map[string]string{"link": "../d/inner", "abs": "/hello.txt"} {
		if got, err := fsys.ReadLink(name); err != nil || got != want {
			t.Errorf("%s -> %q, %v, want %q", name, got, err, want)
		}
		if st := stat(t, fsys, name); st.Size != int64(len(want)) || st.Mode != fs.ModeSymlink|0o777 {
			t.Errorf("%s: %+v", name, st)
		}
	}
	// Through the absolute symlink, and the relative one, whose ".."
	// of the root is the root.
	if got := readFile(t, fsys, "abs"); got != "hello\n" {
		t.Errorf("abs %q", got)
	}
	if got := readFile(t, fsys, "link"); got != "in" {
		t.Errorf("link %q", got)
	}
	st = stat(t, fsys, "times")
	if st.Mode != fs.ModeSetuid|0o755 || st.Nlink != 3 || st.UID != 1 || st.GID != 2 {
		t.Errorf("times: %+v", st)
	}
	if !st.Mtime.Equal(when) || !st.Atime.Equal(when.Add(time.Hour)) || !st.Ctime.Equal(when.Add(2*time.Hour)) || !st.Btime.IsZero() {
		t.Errorf("times: mtime %v, atime %v, ctime %v, btime %v", st.Mtime, st.Atime, st.Ctime, st.Btime)
	}
	// A creation time is the change time too, as Linux takes it.
	st = stat(t, fsys, "longtimes")
	if !st.Btime.Equal(long) || !st.Ctime.Equal(long) || !st.Mtime.Equal(long.Add(time.Second)) {
		t.Errorf("longtimes: mtime %v, ctime %v, btime %v", st.Mtime, st.Ctime, st.Btime)
	}
	if st := stat(t, fsys, "d"); st.Mode != fs.ModeDir|0o755 || st.UID != 1000 {
		t.Errorf("d: %+v", st)
	}
	if got := readFile(t, fsys, "d/inner"); got != "in" {
		t.Errorf("d/inner %q", got)
	}
	if err := fstest.TestFS(fsys, "hello.txt", "d/inner", "abs"); err != nil {
		t.Error(err)
	}
}

// A Rock Ridge name that isn't UTF-8 is listed as it is recorded, and its
// entry is opened from the listing, as fs.FS takes no such path.
func TestByteNames(t *testing.T) {
	fsys := open(t, newBuilder(2048).image(rrRoot(&tnode{name: "CAFE", data: []byte("latin-1"), su: func(*tnode) []byte {
		return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "caf\xe9"))
	}})))
	entries, err := fsys.ReadDir(".")
	if err != nil || len(entries) != 1 || entries[0].Name() != "caf\xe9" {
		t.Fatalf("entries %v, %v", entries, err)
	}
	if _, err := fsys.Stat("caf\xe9"); !errors.Is(err, fs.ErrInvalid) {
		t.Errorf("Stat: %v", err)
	}
	f, err := entries[0].(*DirEntry).Open()
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(f); err != nil || string(b) != "latin-1" {
		t.Errorf("read %q, %v", b, err)
	}
}

func TestPlainNames(t *testing.T) {
	file := func(name string, flags byte) *tnode {
		return &tnode{name: name, data: []byte(name), flags: flags}
	}
	root := &tnode{dir: true, children: []*tnode{
		file("README.TXT;1", 0),
		file("NOEXT.;1", 0),
		file("VER;2", 0),
		file("A;B;1", 0),
		file("HIDDEN.TXT;1", flagHidden),
		file("ASSOC.TXT;1", flagAssociated),
		{name: "DIR", dir: true, children: []*tnode{file("X.;1", 0)}},
	}}
	fsys := open(t, newBuilder(2048).image(root))
	if fsys.RockRidge() {
		t.Error("RockRidge")
	}
	want := []string{"readme.txt", "noext", "ver.2", "a.b", "hidden.txt", "dir"}
	if got := names(t, fsys, "."); !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
	if got := readFile(t, fsys, "a.b"); got != "A;B;1" {
		t.Errorf("a.b %q", got)
	}
	// Lookup is of the listed name, exactly.
	if _, err := fsys.Stat("README.TXT"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("README.TXT: %v", err)
	}
	if st := stat(t, fsys, "hidden.txt"); !st.Hidden || st.Mode != 0o555 || st.Nlink != 1 {
		t.Errorf("hidden.txt: %+v", st)
	}
	if st := stat(t, fsys, "dir"); st.Mode != fs.ModeDir|0o555 {
		t.Errorf("dir: %+v", st)
	}
	if err := fstest.TestFS(fsys, "readme.txt", "dir/x"); err != nil {
		t.Error(err)
	}
}

func TestJoliet(t *testing.T) {
	jfile := func(name, data string) *tnode {
		return &tnode{name: string(ucs2Bytes(name)), data: []byte(data)}
	}
	primary := func() *tnode {
		return &tnode{dir: true, children: []*tnode{{name: "FILE.TXT;1", data: []byte("plain")}}}
	}
	b := newBuilder(2048)
	b.joliet = &tnode{dir: true, children: []*tnode{
		jfile("Smörgås.txt;1", "unicode"),
		jfile("dots...", "dots"),
		jfile("\U0001F600 face", "pair"),
		{name: string(append(ucs2Bytes("lone"), 0xd8, 0x00)), data: []byte("lone")},
		{name: string(ucs2Bytes("Sub")), dir: true, children: []*tnode{jfile("Deep", "deep")}},
	}}
	b.label = "Joliet"
	fsys := open(t, b.image(primary()))
	if fsys.RockRidge() || fsys.JolietLevel() != 3 || fsys.Label() != "Joliet" {
		t.Errorf("RockRidge %v, JolietLevel %d, Label %q", fsys.RockRidge(), fsys.JolietLevel(), fsys.Label())
	}
	// A label padded with zeros, rather than spaces, ends at the first.
	b.label = "Zeros"
	img := b.image(primary())
	for s := 16; ; s++ {
		d := img[s*sectorSize:]
		if d[0] == vdSupplementary {
			clear(d[40+2*len(b.label) : 72])
			break
		}
	}
	if got := open(t, img).Label(); got != "Zeros" {
		t.Errorf("label of zeros %q", got)
	}
	want := []string{"Smörgås.txt", "dots", "\U0001F600 face", "lone", "Sub"}
	if got := names(t, fsys, "."); !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
	// Regardless of ASCII and Latin-1 case and of dots at the end.
	for name, data := range map[string]string{"SMöRGåS.TXT": "unicode", "DOTS.": "dots", "sub/deep...": "deep"} {
		if got := readFile(t, fsys, name); got != data {
			t.Errorf("%s: %q, want %q", name, got, data)
		}
	}
	if st := stat(t, fsys, "lone"); st.Mode != 0o555 || st.UID != 0 {
		t.Errorf("lone: %+v", st)
	}

	// Rock Ridge is used over Joliet, but not where its root is empty.
	for _, empty := range []bool{false, true} {
		b := newBuilder(2048)
		b.joliet = &tnode{dir: true, children: []*tnode{jfile("joliet", "j")}}
		root := rrRoot(rrFile("rock", sIFREG|0o644, "r"))
		if empty {
			root.children = nil
		}
		fsys := open(t, b.image(root))
		want := []string{"rock"}
		if empty {
			want = []string{"joliet"}
		}
		if got := names(t, fsys, "."); !slices.Equal(got, want) || fsys.RockRidge() == empty {
			t.Errorf("empty %v: names %q, want %q, RockRidge %v", empty, got, want, fsys.RockRidge())
		}
	}

	// Joliet alone, of no primary descriptor.
	b = newBuilder(2048)
	b.noPrimary = true
	b.joliet = &tnode{dir: true, children: []*tnode{jfile("only", "o")}}
	fsys = open(t, b.image(primary()))
	if got := names(t, fsys, "."); !slices.Equal(got, []string{"only"}) {
		t.Errorf("Joliet alone: %q", got)
	}
}

// sectionRecs returns the records of a file of sections, of their
// extents and sizes, the last named name.
func sectionRecs(name string, extents, sizes []uint32) func(*tnode) [][]byte {
	return func(*tnode) [][]byte {
		var recs [][]byte
		for i := range extents {
			flags := byte(flagMultiple)
			if i == len(extents)-1 {
				flags = 0
			}
			recs = append(recs, record([]byte(name), extents[i], sizes[i], flags, [7]byte{}, nil))
		}
		return recs
	}
}

func TestSections(t *testing.T) {
	b := newBuilder(2048)
	// Three sections, not in order, of 4096, 2048 and 100 bytes.
	start := b.alloc(8)
	data := make([]byte, 4096+2048+100)
	for i := range data {
		data[i] = byte(i / 2048)
	}
	b.put(start+5, 0, data[:4096])
	b.put(start, 0, data[4096:6144])
	b.put(start+1, 0, data[6144:])
	// Sections of a size not of whole blocks before the last are read
	// as Linux maps them, of their whole blocks, the rest from the next.
	b.put(start+3, 0, []byte("ABC"))
	b.put(start+4, 0, []byte("DEF"))
	root := &tnode{dir: true, children: []*tnode{
		{name: "FILE.;1", recs: sectionRecs("FILE.;1", []uint32{start + 5, start, start + 1}, []uint32{4096, 2048, 100})},
		{name: "ODD.;1", recs: sectionRecs("ODD.;1", []uint32{start + 3, start + 4}, []uint32{2, 3})},
	}}
	fsys := open(t, b.image(root))
	if got := names(t, fsys, "."); !slices.Equal(got, []string{"file", "odd"}) {
		t.Errorf("names %q", got)
	}
	if got := readFile(t, fsys, "file"); got != string(data) {
		t.Errorf("file of %d bytes, want %d", len(got), len(data))
	}
	if got := readFile(t, fsys, "odd"); got != "DEF\x00\x00" {
		t.Errorf("odd %q", got)
	}
	entries, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	x, err := entries[0].(*DirEntry).Extents()
	bs := int64(2048)
	want := []Extent{{int64(start+5) * bs, 4096}, {int64(start) * bs, 2148}}
	if err != nil || !slices.Equal(x, want) {
		t.Errorf("extents %v, %v, want %v", x, err, want)
	}
	if err := fstest.TestFS(fsys, "file", "odd"); err != nil {
		t.Error(err)
	}
}

// TestSectionNames checks that names are looked up in each record of a
// file of sections, as Linux's isofs_find_entry matches them, the entry
// found of the record of the name, where the listing has the name of the
// last record and the file of all.
func TestSectionNames(t *testing.T) {
	b := newBuilder(2048)
	start := b.alloc(2)
	b.put(start, 0, bytes.Repeat([]byte("a"), 2048))
	b.put(start+1, 0, []byte("bcd"))
	root := &tnode{dir: true, children: []*tnode{{name: "A.;1", recs: func(*tnode) [][]byte {
		return [][]byte{
			record([]byte("A.;1"), start, 2048, flagMultiple, [7]byte{}, nil),
			record([]byte("B.;1"), start+1, 3, 0, [7]byte{}, nil),
		}
	}}}}
	fsys := open(t, b.image(root))
	entries, err := fsys.ReadDir(".")
	if err != nil || len(entries) != 1 || entries[0].Name() != "b" {
		t.Fatalf("entries %v, %v", entries, err)
	}
	if info, err := entries[0].Info(); err != nil || info.Size() != 2051 {
		t.Errorf("listed b: %v, %v", info, err)
	}
	if got := readFile(t, fsys, "a"); got != strings.Repeat("a", 2048)+"bcd" {
		t.Errorf("a of %d bytes", len(got))
	}
	if got := readFile(t, fsys, "b"); got != "bcd" {
		t.Errorf("b %q", got)
	}
	if a, b := stat(t, fsys, "a"), stat(t, fsys, "b"); a.Ino == b.Ino || a.Size != 2051 || b.Size != 3 {
		t.Errorf("a %+v, b %+v", a, b)
	}
}

func TestRelocation(t *testing.T) {
	// The directory moved, its CL entry in deep, and its records in
	// rr_moved, hidden with RE.
	moved := rrDir("moved", rrFile("f", sIFREG|0o644, "moved file"))
	moved.dotSU = func(*tnode) []byte { return pxEntry(sIFDIR|0o700, 2, 5, 5) }
	movedRec := moved.su
	moved.su = func(n *tnode) []byte { return cat(movedRec(n), reEntry()) }
	var deep *tnode
	cl := &tnode{name: "MOVED", su: func(*tnode) []byte {
		return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "moved"), clEntry(moved.extent))
	}}
	deep = rrDir("deep", cl)
	rrMoved := rrDir("rr_moved", moved)
	root := rrRoot(deep, rrMoved)
	fsys := open(t, newBuilder(2048).image(root))
	if got := names(t, fsys, "rr_moved"); len(got) != 0 {
		t.Errorf("rr_moved lists %q", got)
	}
	st := stat(t, fsys, "deep/moved")
	if st.Mode != fs.ModeDir|0o700 || st.UID != 5 {
		t.Errorf("deep/moved: %+v", st)
	}
	if got := readFile(t, fsys, "deep/moved/f"); got != "moved file" {
		t.Errorf("deep/moved/f %q", got)
	}

	// A directory in a relocated one can be relocated too.
	again := rrDir("again")
	moved.children = append(moved.children, &tnode{name: "AGAIN", su: func(*tnode) []byte {
		return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "again"), clEntry(again.extent))
	}})
	rrMoved.children = append(rrMoved.children, again)
	again.su = func(n *tnode) []byte { return cat(nmEntry(0, "again"), reEntry()) }
	fsys = open(t, newBuilder(2048).image(rrRoot(rrDir("deep", cl), rrMoved)))
	if got := names(t, fsys, "deep/moved"); !slices.Equal(got, []string{"f", "again"}) {
		t.Errorf("deep/moved: %q", got)
	}
}

func TestContinuation(t *testing.T) {
	b := newBuilder(2048)
	area := b.alloc(1)
	long := strings.Repeat("n", 200)
	b.put(area, 100, cat(nmEntry(1, long), nmEntry(0, "-end")))
	target := slEntry(0, slComp(0, strings.Repeat("t", 200)), slComp(0, "x"))
	b.put(area, 400, target)
	cut := cat(nmEntry(1, strings.Repeat("b", 100)), nmEntry(0, "ccccc"), nmEntry(0, "d"))
	b.put(area, 700, cut)
	root := rrRoot(
		&tnode{name: "LONG", su: func(*tnode) []byte {
			return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(1, "start-"), ceEntry(area, 100, uint32(len(nmEntry(1, long))+len(nmEntry(0, "-end")))))
		}},
		&tnode{name: "LINK", su: func(*tnode) []byte {
			return cat(pxEntry(sIFLNK|0o777, 1, 0, 0), nmEntry(0, "link"), ceEntry(area, 400, uint32(len(target))))
		}},
		// Of a continuation outside the volume, which fails the name,
		// and leaves the entry out.
		&tnode{name: "OUTSIDE", su: func(*tnode) []byte {
			return cat(nmEntry(0, "outside"), ceEntry(1<<20, 0, 10))
		}},
		// A name of more than 255 bytes is cut at the entry that
		// makes it longer.
		&tnode{name: "CUT", su: func(*tnode) []byte {
			return cat(nmEntry(1, strings.Repeat("a", 150)), ceEntry(area, 700, uint32(len(cut))))
		}},
	)
	fsys := open(t, b.image(root))
	want := []string{"start-" + long + "-end", "link", strings.Repeat("a", 150) + strings.Repeat("b", 100) + "ccccc"}
	if got := names(t, fsys, "."); !slices.Equal(got, want) {
		t.Errorf("names %q, want %q", got, want)
	}
	if got, err := fsys.ReadLink("link"); err != nil || got != strings.Repeat("t", 200)+"/x" {
		t.Errorf("link -> %q, %v", got, err)
	}
}

// TestRockLinkZero checks a symlink target ends at a zero byte, as
// Linux's readlink and path walk take it with strlen, while its size is
// of all its components.
func TestRockLinkZero(t *testing.T) {
	link := func(name string, comps ...[]byte) *tnode {
		return &tnode{name: isoUpper(name), su: func(*tnode) []byte {
			return cat(pxEntry(sIFLNK|0o777, 1, 0, 0), nmEntry(0, name), slEntry(0, comps...))
		}}
	}
	root := rrRoot(
		rrFile("hello.txt", sIFREG|0o640, "hello\n"),
		link("mid", slComp(0, "hello.txt\x00x"), slComp(0, "y")),
		link("first", slComp(0, "\x00hello.txt")),
		link("second", slComp(0, "hello.txt"), slComp(0, "\x00x")),
	)
	fsys := open(t, newBuilder(2048).image(root))
	for _, c := range []struct {
		name, target string
		size         int64
		// read is what reading the symlink reads, "" of the directory
		// it is in.
		read string
	}{
		{"mid", "hello.txt", 13, "hello\n"},
		// Of an empty target, which leaves the walk where it is.
		{"first", "", 10, ""},
		// The slash between the components is before the zero byte.
		{"second", "hello.txt/", 12, ""},
	} {
		if got, err := fsys.ReadLink(c.name); got != c.target || err != nil {
			t.Errorf("%s -> %q, %v, want %q", c.name, got, err, c.target)
		}
		if st := stat(t, fsys, c.name); st.Size != c.size {
			t.Errorf("%s: size %d, want %d", c.name, st.Size, c.size)
		}
		info, err := fs.Stat(fsys, c.name)
		switch {
		case c.read != "":
			if got := readFile(t, fsys, c.name); got != c.read {
				t.Errorf("%s reads %q, want %q", c.name, got, c.read)
			}
		case c.target == "":
			if err != nil || !info.IsDir() {
				t.Errorf("%s: %v, %v, want the root", c.name, info, err)
			}
		default:
			if !errors.Is(err, errNotDir) {
				t.Errorf("%s: %v, %v, want not a directory", c.name, info, err)
			}
		}
	}
}

// failingReader fails reads of the bytes from off to end with err,
// after the bytes before them, and once only where once is set.
type failingReader struct {
	r        io.ReaderAt
	off, end int64
	err      error
	once     bool
}

func (r *failingReader) ReadAt(b []byte, off int64) (int, error) {
	if off < r.end && off+int64(len(b)) > r.off {
		n := 0
		if off < r.off {
			n, _ = r.r.ReadAt(b[:r.off-off], off)
		}
		err := r.err
		if r.once {
			r.off, r.end = 0, 0
		}
		return n, err
	}
	return r.r.ReadAt(b, off)
}

// A continuation area that can't be read fails what needs it, rather than
// being taken as damage, which would leave the entry out.
func TestContinuationReadError(t *testing.T) {
	b := newBuilder(2048)
	area := b.alloc(1)
	b.put(area, 0, cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "file")))
	root := rrRoot(
		rrFile("other", sIFREG|0o644, "x"),
		&tnode{name: "FILE", su: func(*tnode) []byte {
			return ceEntry(area, 0, uint32(len(pxEntry(0, 0, 0, 0))+len(nmEntry(0, "file"))))
		}},
	)
	img := b.image(root)
	r := &failingReader{r: bytes.NewReader(img), off: int64(area) * 2048, end: int64(area+1) * 2048, err: errRead}
	fsys, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.ReadDir("."); !errors.Is(err, errRead) {
		t.Errorf("ReadDir: %v", err)
	}
	if _, err := fsys.Stat("file"); !errors.Is(err, errRead) {
		t.Errorf("Stat: %v", err)
	}
	// An entry before it is looked up, as the lookup stops there.
	if _, err := fsys.Stat("other"); err != nil {
		t.Errorf("Stat of the entry before: %v", err)
	}
	r.err = nil
	r.off, r.end = 0, 0
	if got := names(t, fsys, "."); !slices.Equal(got, []string{"other", "file"}) {
		t.Errorf("names %q", got)
	}
}

// countingReader counts the reads of r.
type countingReader struct {
	r     io.ReaderAt
	reads int
}

func (r *countingReader) ReadAt(b []byte, off int64) (int, error) {
	r.reads++
	return r.r.ReadAt(b, off)
}

// A file's blocks in a row are read at once, and a read the end of the
// image cuts short returns the bytes before it.
func TestReadData(t *testing.T) {
	data := make([]byte, 3*2048+100)
	for i := range data {
		data[i] = byte(i % 253)
	}
	img := newBuilder(2048).image(rrRoot(rrFile("file", sIFREG|0o644, string(data))))
	r := &countingReader{r: bytes.NewReader(img)}
	fsys, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fsys.Open("file")
	if err != nil {
		t.Fatal(err)
	}
	r.reads = 0
	got := make([]byte, len(data))
	if n, err := f.(io.ReaderAt).ReadAt(got, 0); n != len(data) || err != nil || !bytes.Equal(got, data) {
		t.Fatalf("ReadAt: %d, %v", n, err)
	}
	if r.reads != 1 {
		t.Errorf("%d reads of the image, want 1", r.reads)
	}

	entries, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	ext, err := entries[0].(*DirEntry).Extents()
	if err != nil {
		t.Fatal(err)
	}
	cut := ext[0].Offset + 5000
	fsys = open(t, img[:cut])
	f, err = fsys.Open("file")
	if err != nil {
		t.Fatal(err)
	}
	n, err := f.(io.ReaderAt).ReadAt(got, 0)
	if n != 5000 || !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(got[:n], data[:n]) {
		t.Errorf("ReadAt of a cut image: %d, %v", n, err)
	}
}

// A path is looked up by the names of its directories, reading the
// inode of the entry it names alone, and an open directory's entries are
// read as far as they are listed.
func TestLookupReads(t *testing.T) {
	var dirs []*tnode
	for i := range 300 {
		dirs = append(dirs, rrDir(fmt.Sprintf("d%03d", i), rrFile("f", sIFREG|0o644, "x")))
	}
	r := &countingReader{r: bytes.NewReader(newBuilder(2048).image(rrRoot(dirs...)))}
	fsys, err := Open(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fsys.Stat("d000/f"); err != nil {
		t.Fatal(err)
	}
	// Of each, the block of the directory's records alone.
	r.reads = 0
	for i := range 300 {
		if _, err := fsys.Stat(fmt.Sprintf("d%03d/f", i)); err != nil {
			t.Fatal(err)
		}
	}
	if r.reads > 300 {
		t.Errorf("%d reads of the image for 300 lookups", r.reads)
	}
	if _, err := fsys.Stat("d300"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("d300: %v", err)
	}

	fsys = open(t, newBuilder(2048).image(rrRoot(dirs...)))
	f, err := fsys.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	r.r, r.reads = fsys.r, 0
	fsys.r = r
	if part, err := f.(fs.ReadDirFile).ReadDir(2); err != nil || len(part) != 2 || part[1].Name() != "d001" {
		t.Fatalf("ReadDir(2): %v, %v", part, err)
	}
	if r.reads > 3 {
		t.Errorf("%d reads of the image for 2 entries", r.reads)
	}
	rest, err := f.(fs.ReadDirFile).ReadDir(-1)
	if err != nil || len(rest) != 298 || rest[0].Name() != "d002" {
		t.Errorf("the rest: %d entries, %v", len(rest), err)
	}
}

// zisofsData returns data compressed with zisofs, in blocks of 1<<shift
// bytes, those of zeros of no stream.
func zisofsData(t testing.TB, data []byte, shift uint) []byte {
	t.Helper()
	size := 1 << shift
	blocks := (len(data) + size - 1) / size
	header := make([]byte, 16)
	copy(header, "\x37\xe4\x53\x96\xc9\xdb\xd6\x07")
	binary.LittleEndian.PutUint32(header[8:], uint32(len(data)))
	header[12], header[13] = 4, byte(shift)
	ptrs := make([]byte, 4*(blocks+1))
	var streams []byte
	pos := uint32(len(header) + len(ptrs))
	binary.LittleEndian.PutUint32(ptrs, pos)
	for i := range blocks {
		block := data[i*size : min(len(data), (i+1)*size)]
		if !bytes.Equal(block, make([]byte, len(block))) {
			var buf bytes.Buffer
			w := zlib.NewWriter(&buf)
			if _, err := w.Write(block); err != nil {
				t.Fatal(err)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			streams = append(streams, buf.Bytes()...)
			pos += uint32(buf.Len())
		}
		binary.LittleEndian.PutUint32(ptrs[4*(i+1):], pos)
	}
	return cat(header, ptrs, streams)
}

func TestZisofs(t *testing.T) {
	data := make([]byte, 100_000)
	for i := range 40_000 {
		data[i] = byte(i % 251)
	}
	z := zisofsData(t, data, 15)
	broken := slices.Clone(z)
	// The first block's stream runs too long.
	binary.LittleEndian.PutUint32(broken[16+4:], 1<<20)
	zfile := func(name string, raw []byte, shift byte) *tnode {
		return &tnode{name: strings.ToUpper(name), data: raw, su: func(*tnode) []byte {
			return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, name), zfEntry(4, shift, uint32(len(data))))
		}}
	}
	// A stream past the page the file's size ends in, where Linux reads
	// none of it, though in the file's extent.
	small := zisofsData(t, data[:100], 15)
	far := cat(small[:24], make([]byte, 10000-24), small[24:])
	binary.LittleEndian.PutUint32(far[16:], 10000)
	binary.LittleEndian.PutUint32(far[20:], uint32(10000+len(small)-24))
	farFile := zfile("far", far, 15)
	farFile.su = func(*tnode) []byte {
		return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "far"), zfEntry(4, 15, 100))
	}
	// Streams of a wrong checksum, of a block the file's data fills and of
	// one its size ends in, which Linux fails.
	badSum := slices.Clone(z)
	badSum[binary.LittleEndian.Uint32(z[20:])-1] ^= 0xff
	badTail := slices.Clone(small)
	badTail[len(badTail)-1] ^= 0xff
	badTailFile := zfile("badtail", badTail, 15)
	badTailFile.su = func(*tnode) []byte {
		return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "badtail"), zfEntry(4, 15, 100))
	}
	root := rrRoot(zfile("z", z, 15), zfile("broken", broken, 15), zfile("bigblocks", z, 18), farFile,
		zfile("badsum", badSum, 15), badTailFile)
	fsys := open(t, newBuilder(2048).image(root))
	if got := readFile(t, fsys, "z"); got != string(data) {
		t.Errorf("z: %d bytes, want %d", len(got), len(data))
	}
	if st := stat(t, fsys, "z"); !st.Compressed || st.Size != int64(len(data)) {
		t.Errorf("z: %+v", st)
	}
	f, err := fsys.Open("z")
	if err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 10)
	if n, err := f.(io.ReaderAt).ReadAt(b, 32760); n != 10 || err != nil || !bytes.Equal(b, data[32760:32770]) {
		t.Errorf("ReadAt across blocks: %d, %v, %v", n, err, b)
	}
	for _, name := range []string{"broken", "far", "badsum", "badtail"} {
		if _, err := fs.ReadFile(fsys, name); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Of the stream of a wrong checksum, the pages before the one it
	// ends in read, as Linux marks each page read as it fills it.
	f, err = fsys.Open("badsum")
	if err != nil {
		t.Fatal(err)
	}
	page := make([]byte, pageSize)
	if n, err := f.(io.ReaderAt).ReadAt(page, 0); n != pageSize || err != nil || !bytes.Equal(page, data[:pageSize]) {
		t.Errorf("badsum first page: %d, %v", n, err)
	}
	if n, err := f.(io.ReaderAt).ReadAt(page, 7*pageSize); n != 0 || !errors.Is(err, ErrCorrupt) {
		t.Errorf("badsum last page: %d, %v", n, err)
	}
	block := make([]byte, 1<<15)
	if n, err := f.(io.ReaderAt).ReadAt(block, 0); n != 7*pageSize || !errors.Is(err, ErrCorrupt) {
		t.Errorf("badsum block: %d, %v", n, err)
	}
	// Blocks larger than Linux reads, of a file read as it is recorded.
	if st := stat(t, fsys, "bigblocks"); st.Compressed || st.Size != int64(len(z)) {
		t.Errorf("bigblocks: %+v", st)
	}
	entries, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() == "z" {
			if _, err := e.(*DirEntry).Extents(); !errors.Is(err, ErrCompressed) {
				t.Errorf("z extents: %v", err)
			}
		}
	}
}

// Of a zisofs stream the end of the image cuts short, the pages
// decompressed from what is there read, as on Linux.
func TestZisofsCut(t *testing.T) {
	// Data that doesn't compress, of a stream over several blocks.
	data := make([]byte, 1<<15)
	x := uint32(1)
	for i := range data {
		x = x*1664525 + 1013904223
		data[i] = byte(x >> 24)
	}
	z := zisofsData(t, data, 15)
	img := newBuilder(2048).image(rrRoot(&tnode{name: "Z", data: z, su: func(*tnode) []byte {
		return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "z"), zfEntry(4, 15, uint32(len(data))))
	}}))
	at := bytes.Index(img, z)
	// The stream ends the image, but for its last block.
	if at < 0 || len(img)-(at+len(z)) >= 2048 {
		t.Fatalf("stream at %d of %d", at, len(img))
	}
	fsys := open(t, img[:at+24+5*pageSize/2])
	f, err := fsys.Open("z")
	if err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(data))
	n, err := f.(io.ReaderAt).ReadAt(got, 0)
	if n != 2*pageSize || !errors.Is(err, io.ErrUnexpectedEOF) || !bytes.Equal(got[:n], data[:n]) {
		t.Errorf("ReadAt: %d, %v", n, err)
	}
}

// zisofsLaid returns a file of the zisofs data of data, in blocks of
// 1<<shift bytes, the last block's stream after pad bytes and recorded as
// slack bytes longer than it is, and where in the file the stream's data
// ends.
func zisofsLaid(t *testing.T, data []byte, shift uint, pad, slack int) ([]byte, int) {
	t.Helper()
	z := zisofsData(t, data, shift)
	blocks := (len(data) + 1<<shift - 1) >> shift
	ptr := 16 + 4*blocks
	from, to := int(binary.LittleEndian.Uint32(z[ptr-4:])), int(binary.LittleEndian.Uint32(z[ptr:]))
	stream := z[from:to]
	tail := data[max(0, len(data)-64):]
	at := bytes.LastIndex(stream, tail)
	if at < 0 {
		t.Fatal("data not stored in the stream")
	}
	raw := cat(z[:from], make([]byte, pad), stream, make([]byte, slack))
	binary.LittleEndian.PutUint32(raw[ptr-4:], uint32(from+pad))
	binary.LittleEndian.PutUint32(raw[ptr:], uint32(from+pad+len(stream)+slack))
	return raw, from + pad + at + len(tail)
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func cond[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

// Linux reads a zisofs stream a block of the image at a time, and once
// the last page fills, on only to the end of the block it fills in. A
// block of it that fails to read fails only where Linux needs it.
func TestZisofsReadErrors(t *testing.T) {
	random := make([]byte, 1<<15)
	x := uint32(1)
	for i := range random {
		x = x*1664525 + 1013904223
		random[i] = byte(x >> 24)
	}
	// open returns the file of raw, with its bytes from off to end
	// failing to read.
	open := func(raw []byte, shift byte, size int, off, end int) io.ReaderAt {
		t.Helper()
		img := newBuilder(2048).image(rrRoot(&tnode{name: "Z", data: raw, su: func(*tnode) []byte {
			return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "z"), zfEntry(4, shift, uint32(size)))
		}}))
		at := int64(bytes.Index(img, raw))
		r := &failingReader{r: bytes.NewReader(img), off: at + int64(off), end: at + int64(end), err: errRead}
		fsys, err := Open(r)
		if err != nil {
			t.Fatal(err)
		}
		f, err := fsys.Open("z")
		if err != nil {
			t.Fatal(err)
		}
		return f.(io.ReaderAt)
	}
	got := make([]byte, len(random))

	// The last block of a file, of each size, its data ending in a block
	// of the image with its checksum or before it, with each fault. Linux
	// reads the stream a block of the image at a time, and a block that
	// fails to read fails whole. It stops where the stream ends, or where
	// a page fills to its end, at the end of the block of the image it
	// fills in, and where a block smaller than a page doesn't end the
	// page, it reads on. A page that fails fails whole.
	for _, c := range []struct {
		name  string
		shift uint
		size  int
		// full is of a block that ends its page.
		full bool
	}{
		{"2 KiB leaving the page room", 11, 2048, false},
		{"2 KiB ending the page", 11, 4096, true},
		{"4 KiB", 12, 4096, true},
		{"32 KiB", 15, 1 << 15, true},
	} {
		data := random[:c.size]
		first := (c.size - 1) &^ (1<<c.shift - 1)
		// Of the pages of the block before the one its data ends in.
		before := max(0, (c.size-1)&^(pageSize-1)-first)
		_, natural := zisofsLaid(t, data, c.shift, 0, 0)
		for _, apart := range []bool{false, true} {
			// The data ends 1000 bytes into a block of the image, the
			// checksum after it, or at its end, the checksum in the
			// next.
			target := 1000
			if apart {
				target = 0
			}
			raw, dataEnd := zisofsLaid(t, data, c.shift, (target-natural%2048+2048)%2048, 0)
			last := (dataEnd - 1) &^ 2047
			if dataEnd%2048 != target || (len(raw)-1)/2048 != (dataEnd-1)/2048+btoi(apart) {
				t.Fatalf("%s: data ends at %d, the stream at %d", c.name, dataEnd, len(raw))
			}
			bad := slices.Clone(raw)
			bad[len(bad)-1] ^= 0xff
			// Linux doesn't read the checksum where the page fills
			// in the block of the image before it.
			unread := apart && c.full
			for _, f := range []struct {
				name     string
				raw      []byte
				off, end int
				once     bool
				want     error
			}{
				{"none", raw, 0, 0, false, nil},
				{"a wrong checksum", bad, 0, 0, false, cond(unread, nil, ErrCorrupt)},
				{"the checksum failing once", raw, len(raw) - 4, len(raw), true, cond(unread, nil, errRead)},
				{"the checksum failing", raw, len(raw) - 4, len(raw), false, cond(unread, nil, errRead)},
				{"the data failing", raw, last, last + 2048, false, errRead},
			} {
				img := newBuilder(2048).image(rrRoot(&tnode{name: "Z", data: f.raw, su: func(*tnode) []byte {
					return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "z"), zfEntry(4, byte(c.shift), uint32(c.size)))
				}}))
				at := bytes.Index(img, f.raw)
				r := &failingReader{r: bytes.NewReader(img), off: int64(at + f.off), end: int64(at + f.end), err: errRead, once: f.once}
				fsys, err := Open(r)
				if err != nil {
					t.Fatal(err)
				}
				fl, err := fsys.Open("z")
				if err != nil {
					t.Fatal(err)
				}
				part := make([]byte, c.size-first)
				n, err := fl.(io.ReaderAt).ReadAt(part, int64(first))
				want := len(part)
				if f.want != nil {
					want = before
				}
				if n != want || !errors.Is(err, f.want) || !bytes.Equal(part[:n], data[first:first+n]) {
					t.Errorf("%s, apart %v, %s: %d, %v, want %d, %v", c.name, apart, f.name, n, err, want, f.want)
				}
			}
		}
	}

	// A stream recorded longer than it is, whose end Linux reads no
	// further than.
	short := random[:100]
	raw, dataEnd := zisofsLaid(t, short, 15, 0, 4000)
	if dataEnd >= 2048 || len(raw) < 4096 {
		t.Fatalf("data ends at %d of %d", dataEnd, len(raw))
	}
	if n, err := open(raw, 15, len(short), 2048, 4096).ReadAt(got[:100], 0); n != 100 || err != nil || !bytes.Equal(got[:100], short) {
		t.Errorf("padding: %d, %v", n, err)
	}
	if n, err := open(raw, 15, len(short), 0, 2048).ReadAt(got[:100], 0); n != 0 || !errors.Is(err, errRead) {
		t.Errorf("stream: %d, %v", n, err)
	}
}

func TestDamage(t *testing.T) {
	b := newBuilder(2048)
	self := &tnode{name: "SELF", dir: true}
	root := &tnode{dir: true, children: []*tnode{
		{name: "A.;1", data: []byte("a")},
		self,
		{name: "BADTYPE.;1", data: []byte("x")},
		{name: "Z.;1", data: []byte("z")},
	}}
	// A directory of a record for its own parent.
	self.recs = func(n *tnode) [][]byte {
		return [][]byte{record([]byte("SELF"), root.extent, root.dirSize, flagDir, [7]byte{}, nil)}
	}
	img := b.image(root)
	fsys := open(t, img)
	entries, err := fsys.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 {
		t.Fatalf("entries %v", entries)
	}
	if _, err := fsys.Open("self"); !errors.Is(err, ErrCorrupt) {
		t.Errorf("self: %v", err)
	}
	if !entries[2].IsDir() || entries[2].Name() != "self" {
		t.Errorf("self: %v", entries[2])
	}

	// A record that runs past its block ends the directory.
	dir := int(root.extent) * 2048
	recs := img[dir:]
	off := 0
	for i := 0; i < 4; i++ {
		off += int(recs[off])
	}
	bad := slices.Clone(img)
	bad[dir+off] = 255
	bad[dir+off+recNameLen] = 250
	fsys = open(t, bad)
	got, err := fsys.ReadDir(".")
	if !errors.Is(err, ErrCorrupt) || len(got) != 2 {
		t.Errorf("past the block: %v, %v", got, err)
	}
	// Read a few at a time, the entries before it come once, and then
	// the error.
	f, err := fsys.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	var paged []string
	for {
		part, err := f.(fs.ReadDirFile).ReadDir(1)
		for _, e := range part {
			paged = append(paged, e.Name())
		}
		if err != nil {
			if !errors.Is(err, ErrCorrupt) {
				t.Errorf("paged: %v", err)
			}
			break
		}
		if len(paged) > 2 {
			break
		}
	}
	if len(paged) != 2 || paged[0] == paged[1] {
		t.Errorf("paged: %v", paged)
	}
	if part, err := f.(fs.ReadDirFile).ReadDir(1); len(part) != 0 || err != io.EOF {
		t.Errorf("after the error: %v, %v", part, err)
	}

	// A name after the damage isn't there, as Linux looks it up, and one
	// before it is.
	for _, name := range []string{"z", "badtype", "nosuch"} {
		if _, err := fsys.Stat(name); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("stat %s past the damage: %v", name, err)
		}
	}
	if _, err := fsys.Stat("a"); err != nil {
		t.Errorf("stat a: %v", err)
	}

	// A file whose data is beyond the end of the image.
	cut := img[:len(img)-2048]
	fsys = open(t, cut)
	if _, err := fs.ReadFile(fsys, "z"); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("cut: %v", err)
	}

	// A file type Linux doesn't know is listed, but not read.
	b = newBuilder(2048)
	fsys = open(t, b.image(rrRoot(&tnode{name: "X", su: func(*tnode) []byte {
		return cat(pxEntry(0o170644, 1, 0, 0), nmEntry(0, "x"))
	}})))
	entries, err = fsys.ReadDir(".")
	if err != nil || len(entries) != 1 {
		t.Fatalf("bad type: %v, %v", entries, err)
	}
	if _, err := entries[0].Info(); !errors.Is(err, ErrCorrupt) {
		t.Errorf("bad type: %v", err)
	}
}

func TestInterleaved(t *testing.T) {
	b := newBuilder(2048)
	file := &tnode{name: "I.;1", data: []byte("interleaved")}
	file.recs = func(n *tnode) [][]byte {
		r := record([]byte(n.name), n.extent, 11, 0, [7]byte{}, nil)
		r[recInterleave] = 1
		return [][]byte{r}
	}
	root := &tnode{dir: true, children: []*tnode{file}}
	b.layout(root)
	file.extent = b.alloc(1)
	b.put(file.extent, 0, file.data)
	b.writeDirs(root)
	b.put(firstDescriptor, 0, b.descriptor(vdPrimary, root, uint32(len(b.blocks))))
	b.put(firstDescriptor+1, 0, []byte("\xffCD001\x01"))
	var img []byte
	for _, blk := range b.blocks {
		img = append(img, blk...)
	}
	fsys := open(t, img)
	if st := stat(t, fsys, "i"); st.Size != 0 || !st.Interleaved {
		t.Errorf("i: %+v", st)
	}
}

func TestBlockSizes(t *testing.T) {
	root := func() *tnode {
		return &tnode{dir: true, children: []*tnode{{name: "A.;1", data: bytes.Repeat([]byte("a"), 3000)}}}
	}
	fsys := open(t, newBuilder(1024).image(root()))
	if fsys.BlockSize() != 1024 || readFile(t, fsys, "a") != strings.Repeat("a", 3000) {
		t.Errorf("1024: %d", fsys.BlockSize())
	}
	if _, err := Open(bytes.NewReader(newBuilder(512).image(root()))); !errors.Is(err, ErrNotISO9660) {
		t.Errorf("512: %v", err)
	}
}

func TestNotISO9660(t *testing.T) {
	img := newBuilder(2048).image(&tnode{dir: true})
	if !Detect(img) || Detect(img[:DetectSize-1]) {
		t.Error("Detect")
	}
	for name, img := range map[string][]byte{
		"zeros": make([]byte, 64<<10),
		"short": img[:sectorSize*firstDescriptor+100],
		"high sierra": func() []byte {
			b := slices.Clone(img)
			copy(b[16*2048:], "\x01\x00\x00\x00\x00\x00\x00\x00\x00CDROM")
			return b
		}(),
	} {
		if _, err := Open(bytes.NewReader(img)); !errors.Is(err, ErrNotISO9660) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestXA(t *testing.T) {
	// Rock Ridge entries after CD-XA information, of an image of no SP
	// entry, as Linux looks for them there too.
	xa := []byte{0, 0, 0, 0, 0x8d, 0x55, 'X', 'A', 0, 0, 0, 0, 0, 0}
	root := &tnode{dir: true, children: []*tnode{
		{name: "F.;1", data: []byte("f"), su: func(*tnode) []byte { return cat(xa, pxEntry(sIFREG|0o600, 1, 7, 7), nmEntry(0, "Named")) }},
	}}
	fsys := open(t, newBuilder(2048).image(root))
	// Names aren't looked for there.
	if got := names(t, fsys, "."); !slices.Equal(got, []string{"f"}) {
		t.Errorf("names %q", got)
	}
	if st := stat(t, fsys, "f"); st.Mode != 0o600 || st.UID != 7 {
		t.Errorf("f: %+v", st)
	}
}

func TestDates(t *testing.T) {
	for _, c := range []struct {
		date []byte
		long bool
		// want is the time, and change, where other, the change time.
		want, change time.Time
	}{
		{date: []byte{124, 1, 2, 3, 4, 5, 8}, want: time.Date(2024, 1, 2, 1, 4, 5, 0, time.UTC)},
		{date: []byte{124, 1, 2, 3, 4, 5, 0xf8}, want: time.Date(2024, 1, 2, 5, 4, 5, 0, time.UTC)},
		// An offset of more than 13 hours is left out.
		{date: []byte{124, 1, 2, 3, 4, 5, 60}, want: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)},
		// Of all zeros, as Linux's mktime64 takes month and day 0.
		{date: []byte{0, 0, 0, 0, 0, 0, 0}, want: time.Date(1899, 11, 30, 0, 0, 0, 0, time.UTC)},
		{date: []byte("2020022912345699\x04"), long: true, want: time.Date(2020, 2, 29, 11, 34, 56, 990_000_000, time.UTC)},
		{date: []byte("0000000000000000\x00"), long: true, want: time.Unix(0, 0).UTC()},
		// Of characters other than digits, as Linux counts them, of
		// hundredths of 11 seconds.
		{date: []byte("::::::::::::::::\x01"), long: true, want: time.Unix(288728206610, 1_100_000_000)},
		// Hundredths that wrap at 32 bits to a negative number, kept
		// unsigned but for the change time.
		{
			date: []byte("20200229123456\x00\x00\x00"), long: true,
			want:   time.Unix(1582979696, 3309934592),
			change: time.Unix(1582979695, 14967296),
		},
		// A month that wraps Linux's 32 bit count of days.
		{date: []byte("2020//0100000000\x00"), long: true, want: time.Unix(30925310630400, 0)},
	} {
		change := c.change
		if change.IsZero() {
			change = c.want
		}
		if got := isoDate(c.date, c.long, false); !got.Equal(c.want) {
			t.Errorf("%q: %v, want %v", c.date, got, c.want)
		}
		if got := isoDate(c.date, c.long, true); !got.Equal(change) {
			t.Errorf("%q: change %v, want %v", c.date, got, change)
		}
	}
}
