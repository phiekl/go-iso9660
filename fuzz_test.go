// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strings"
	"testing"
	"time"
)

// seeds returns images of the structures the reader takes, for fuzzing.
func seeds(t testing.TB) [][]byte {
	var out [][]byte
	when := time.Date(2024, 5, 6, 7, 8, 9, 0, time.UTC)
	out = append(out, newBuilder(2048).image(rrRoot(
		rrFile("file", sIFREG|0o644, "data of a file"),
		&tnode{name: "LINK", su: func(*tnode) []byte {
			return cat(pxEntry(sIFLNK|0o777, 1, 0, 0), nmEntry(0, "link"), slEntry(0, slComp(4, ""), slComp(0, "file")))
		}},
		&tnode{name: "DEV", su: func(*tnode) []byte {
			return cat(pxEntry(sIFCHR|0o600, 1, 0, 0), pnEntry(0, 0x0103), nmEntry(0, "dev"),
				tfEntry(tfModify|tfLongForm, longDate(when)))
		}},
		rrDir("dir", rrFile("inner", sIFREG|0o600, "inner")),
	)))

	b := newBuilder(2048)
	b.joliet = &tnode{dir: true, children: []*tnode{
		{name: string(ucs2Bytes("Joliet name;1")), data: []byte("joliet")},
		{name: string(ucs2Bytes("Dir")), dir: true, children: []*tnode{{name: string(ucs2Bytes("x")), data: []byte("x")}}},
	}}
	out = append(out, b.image(&tnode{dir: true, children: []*tnode{{name: "PLAIN.TXT;1", data: []byte("plain"), date: shortDate(when, 4)}}}))

	b = newBuilder(2048)
	start := b.alloc(3)
	b.put(start, 0, bytes.Repeat([]byte("s"), 5000))
	moved := rrDir("moved", rrFile("f", sIFREG|0o644, "moved"))
	moved.su = func(*tnode) []byte { return cat(nmEntry(0, "moved"), reEntry()) }
	area := b.alloc(1)
	b.put(area, 0, nmEntry(0, "-continued"))
	out = append(out, b.image(rrRoot(
		&tnode{name: "SECTIONS", recs: sectionRecs("SECTIONS", []uint32{start, start + 1}, []uint32{2048, 2952})},
		rrDir("deep", &tnode{name: "MOVED", su: func(*tnode) []byte {
			return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "moved"), clEntry(moved.extent))
		}}),
		rrDir("rr_moved", moved),
		&tnode{name: "CE", data: []byte("ce"), su: func(*tnode) []byte {
			return cat(nmEntry(1, "name"), ceEntry(area, 0, uint32(len(nmEntry(0, "-continued")))))
		}},
	)))

	data := bytes.Repeat([]byte("zisofs "), 10000)
	z := zisofsData(t, data, 15)
	out = append(out, newBuilder(1024).image(rrRoot(&tnode{name: "Z", data: z, su: func(*tnode) []byte {
		return cat(pxEntry(sIFREG|0o644, 1, 0, 0), nmEntry(0, "z"), zfEntry(4, 15, uint32(len(data))))
	}})))
	return out
}

// readLimit is how much of a file the fuzz tests read.
const readLimit = 1 << 20

func FuzzOpen(f *testing.F) {
	for _, img := range seeds(f) {
		f.Add(img)
	}
	f.Fuzz(func(t *testing.T, img []byte) {
		fsys, err := Open(bytes.NewReader(img))
		if err != nil {
			if !errors.Is(err, ErrNotISO9660) && !unreadable(err) {
				t.Fatalf("Open: %v", err)
			}
			return
		}
		root, err := fsys.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		w := &walker{t: t, fsys: fsys, img: img, dirs: map[uint64]bool{}}
		w.dir(root, "")
		// Paths are looked up as the entries are listed.
		left := 200
		_ = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if left--; left < 0 {
				return fs.SkipAll
			}
			if err != nil {
				// Of a directory of a name of any bytes, which can't
				// be looked up by its path, or of a name listed
				// twice, looked up as the first of it, which may not
				// be a directory.
				if fs.ValidPath(p) && !errors.Is(err, errNotDir) {
					w.check(p, err)
				}
				return nil
			}
			// Of names that are valid paths, which a Rock Ridge
			// name of any bytes isn't. A name listed twice is
			// looked up as the first of it.
			if _, err := fsys.Lstat(p); err != nil && fs.ValidPath(p) {
				w.check(p, err)
			}
			return nil
		})
	})
}

// FuzzReadErrors checks that a read of the image that fails, once or
// for good, fails only what needs it, with its error, and is never taken
// as damage, on images of any damage. TestReadErrors fails each block of
// the seeds.
func FuzzReadErrors(f *testing.F) {
	for _, img := range seeds(f) {
		for _, off := range []int{16 * 2048, len(img) / 2, len(img) - 2048} {
			f.Add(img, uint32(off), uint16(2047), false)
			f.Add(img, uint32(off), uint16(0), true)
		}
	}
	f.Fuzz(func(t *testing.T, img []byte, off uint32, length uint16, once bool) {
		if len(img) == 0 {
			return
		}
		start := int64(off) % int64(len(img))
		readErrors(t, img, start, start+int64(length)+1, once)
	})
}

// Each block of the seeds that fails to read, once or for good, and a
// read that fails within a block, fails only what needs it.
func TestReadErrors(t *testing.T) {
	for i, img := range seeds(t) {
		for off := int64(0); off < int64(len(img)); off += 2048 {
			for _, once := range []bool{false, true} {
				t.Run(fmt.Sprintf("seed %d at %d once %v", i, off, once), func(t *testing.T) {
					readErrors(t, img, off, off+2048, once)
					readErrors(t, img, off+1000, off+1001, once)
				})
			}
		}
	}
}

var errRead = errors.New("read failed")

// readErrors checks that where the reads of img from start to end fail,
// once or for good, what doesn't fail with the error of that reads as it
// does where none fails.
func readErrors(t *testing.T, img []byte, start, end int64, once bool) {
	t.Helper()
	r := &failingReader{r: bytes.NewReader(img), off: start, end: end, err: errRead, once: once}
	clean, cleanErr := Open(bytes.NewReader(img))
	fsys, err := Open(r)
	switch {
	case errors.Is(err, errRead):
		return
	case fmt.Sprint(err) != fmt.Sprint(cleanErr):
		t.Fatalf("Open: %v, without the failure %v", err, cleanErr)
	case err != nil:
		return
	}
	if fsys.RockRidge() != clean.RockRidge() || fsys.JolietLevel() != clean.JolietLevel() || fsys.Label() != clean.Label() {
		t.Fatalf("Open: Rock Ridge %v, Joliet %d, label %q, without the failure %v, %d, %q",
			fsys.RockRidge(), fsys.JolietLevel(), fsys.Label(), clean.RockRidge(), clean.JolietLevel(), clean.Label())
	}
	want := map[string]result{}
	for _, res := range survey(clean) {
		want[res.key] = res
	}
	failed := 0
	for _, res := range survey(fsys) {
		if errors.Is(res.err, errRead) {
			// A read that fails once fails what read it, and is read
			// again after.
			if failed++; once && failed > 1 {
				t.Fatalf("%s: %v, after it failed once", res.key, res.err)
			}
			continue
		}
		w, ok := want[res.key]
		if !ok {
			t.Fatalf("%s: not done without the failure", res.key)
		}
		if res.val != w.val || fmt.Sprint(res.err) != fmt.Sprint(w.err) {
			t.Fatalf("%s: %q, %v, without the failure %q, %v", res.key, res.val, res.err, w.val, w.err)
		}
	}
}

// result is what an operation on a file system returned, of a key of the
// operation and of where the entry is listed.
type result struct {
	key, val string
	err      error
}

// survey reads all of fsys, through listings and lookups, and returns
// what each operation returned, in order.
func survey(fsys *FS) []result {
	s := &surveyor{fsys: fsys, dirs: map[uint64]bool{}}
	root, err := fsys.Open(".")
	s.add("open", "", err)
	if err == nil {
		s.dir(root, "", ".")
	}
	return s.out
}

type surveyor struct {
	fsys    *FS
	out     []result
	dirs    map[uint64]bool
	entries int
}

func (s *surveyor) add(key, val string, err error) {
	s.out = append(s.out, result{key: key, val: val, err: err})
}

// dir surveys the directory f, of the key at and the path p.
func (s *surveyor) dir(f fs.File, at, p string) {
	defer f.Close()
	// A name looked up first reads all of the directory, for lookups to
	// meet a read that fails before listings do.
	if fs.ValidPath(p) {
		missing, err := s.fsys.Lstat(path.Join(p, "no such entry"))
		s.add("missing "+at, describe(missing), err)
	}
	entries, err := f.(fs.ReadDirFile).ReadDir(-1)
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	s.add("list "+at, strings.Join(names, "\x00"), err)
	if fs.ValidPath(p) {
		looked, err := s.fsys.ReadDir(p)
		names = names[:0]
		for _, e := range looked {
			names = append(names, e.Name())
		}
		s.add("readdir "+at, strings.Join(names, "\x00"), err)
	}
	for i, e := range entries {
		if s.entries++; s.entries > 2000 {
			return
		}
		s.entry(e.(*DirEntry), fmt.Sprintf("%s/%d", at, i), path.Join(p, e.Name()))
	}
}

func (s *surveyor) entry(d *DirEntry, at, p string) {
	info, err := d.Info()
	s.add("info "+at, describe(info), err)
	if fs.ValidPath(p) {
		looked, err := s.fsys.Lstat(p)
		s.add("lstat "+at, describe(looked), err)
		target, err := s.fsys.ReadLink(p)
		s.add("readlink "+at, target, err)
	}
	if info == nil {
		return
	}
	if info.IsDir() {
		if ino := info.Sys().(*Stat).Ino; s.dirs[ino] {
			return
		} else {
			s.dirs[ino] = true
		}
	}
	f, err := d.Open()
	s.add("open "+at, "", err)
	if err != nil {
		return
	}
	if info.IsDir() {
		s.dir(f, at, p)
		return
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, readLimit))
	s.add("read "+at, digest(b), err)
	if err == nil && len(b) > 0 {
		part := make([]byte, min(len(b), 5000))
		n, err := f.(io.ReaderAt).ReadAt(part, int64(len(b)-len(part)))
		s.add("readat "+at, digest(part[:n]), err)
	}
	if x, err := d.Extents(); err != nil || len(x) > 0 {
		s.add("extents "+at, fmt.Sprint(x), err)
	}
}

// digest returns the length and hash of b.
func digest(b []byte) string {
	sum := sha256.Sum256(b)
	return fmt.Sprintf("%d %s", len(b), hex.EncodeToString(sum[:8]))
}

// describe returns what info says of its entry.
func describe(info fs.FileInfo) string {
	if info == nil {
		return ""
	}
	return fmt.Sprintf("%s %v %d %+v", info.Name(), info.Mode(), info.Size(), *info.Sys().(*Stat))
}

// walker reads all of a file system, as an archive reader would, and
// checks that what it reads agrees.
type walker struct {
	t       *testing.T
	fsys    *FS
	img     []byte
	dirs    map[uint64]bool
	entries int
}

// check fails the test for err, unless it is of damage or the image cut
// short.
func (w *walker) check(name string, err error) {
	w.t.Helper()
	if err != nil && !unreadable(err) {
		w.t.Fatalf("%s: %v", name, err)
	}
}

func (w *walker) dir(f fs.File, name string) {
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		w.t.Fatal(err)
	}
	if ino := info.Sys().(*Stat).Ino; w.dirs[ino] {
		return
	} else {
		w.dirs[ino] = true
	}
	entries, err := f.(fs.ReadDirFile).ReadDir(-1)
	w.check(name, err)
	for _, e := range entries {
		if w.entries++; w.entries > 10000 {
			return
		}
		w.entry(e.(*DirEntry), name+"/"+e.Name())
	}
}

func (w *walker) entry(d *DirEntry, name string) {
	info, err := d.Info()
	if err != nil {
		w.check(name, err)
		if _, err := d.Open(); err == nil {
			w.t.Fatalf("%s: opened, but no info", name)
		}
		return
	}
	if info.Mode().Type() != d.Type() {
		w.t.Fatalf("%s: type %v, listed %v", name, info.Mode().Type(), d.Type())
	}
	f, err := d.Open()
	if err != nil {
		w.t.Fatalf("%s: %v", name, err)
	}
	st := info.Sys().(*Stat)
	switch {
	case info.IsDir():
		w.dir(f, name)
		return
	case info.Mode().IsRegular():
		w.file(d, f, st, name)
	case info.Mode()&fs.ModeSymlink != 0:
		b, err := io.ReadAll(io.LimitReader(f, readLimit))
		w.check(name, err)
		if err == nil && int64(len(b)) > st.Size {
			w.t.Fatalf("%s: target of %d bytes, size %d", name, len(b), st.Size)
		}
	}
	_ = f.Close()
}

func (w *walker) file(d *DirEntry, f fs.File, st *Stat, name string) {
	b, err := io.ReadAll(io.LimitReader(f, readLimit))
	w.check(name, err)
	if err == nil && int64(len(b)) != min(st.Size, readLimit) {
		w.t.Fatalf("%s: read %d bytes of %d", name, len(b), st.Size)
	}
	if err == nil && len(b) > 10 {
		// A read at an offset reads the same.
		part := make([]byte, 7)
		if n, err := f.(io.ReaderAt).ReadAt(part, 3); err != nil || n != 7 || !bytes.Equal(part, b[3:10]) {
			w.t.Fatalf("%s: ReadAt %q, %v, read %q", name, part[:n], err, b[3:10])
		}
	}
	extents, xerr := d.Extents()
	switch {
	case st.Compressed:
		if !errors.Is(xerr, ErrCompressed) {
			w.t.Fatalf("%s: extents of a compressed file: %v", name, xerr)
		}
		return
	case xerr != nil:
		// Of a section past those Linux reads or of a record it can't
		// read, as the read finds too.
		w.check(name, xerr)
		if err == nil && st.Size <= readLimit {
			w.t.Fatalf("%s: extents: %v, but read", name, xerr)
		}
		return
	}
	// The extents hold what is read.
	var whole []byte
	total := int64(0)
	for _, x := range extents {
		total += x.Size
		if x.Offset < 0 || x.Size <= 0 {
			w.t.Fatalf("%s: extent %+v", name, x)
		}
		if len(whole) < readLimit {
			end := min(x.Offset+x.Size, int64(len(w.img)))
			if x.Offset < end {
				whole = append(whole, w.img[x.Offset:end]...)
			}
		}
	}
	if total != st.Size {
		w.t.Fatalf("%s: extents of %d bytes, size %d", name, total, st.Size)
	}
	if err == nil && !bytes.HasPrefix(whole, b[:min(len(b), len(whole))]) {
		w.t.Fatalf("%s: extents hold other data than read", name)
	}
}

func TestSeeds(t *testing.T) {
	for i, img := range seeds(t) {
		fsys, err := Open(bytes.NewReader(img))
		if err != nil {
			t.Fatalf("seed %d: %v", i, err)
		}
		root, err := fsys.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		w := &walker{t: t, fsys: fsys, img: img, dirs: map[uint64]bool{}}
		w.dir(root, "")
		if w.entries < 1 {
			t.Errorf("seed %d: %d entries", i, w.entries)
		}
	}
}
