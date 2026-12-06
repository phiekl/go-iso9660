// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"slices"
	"testing"
)

// rrArea is a system use area of a chain of them, the first that of a
// record, the others continuation areas, each in a block of its own.
type rrArea struct {
	block, off uint32
	// ents are the area's entries, a nil one where the CE entry to the
	// next area goes.
	ents [][]byte
	// ce replaces the CE entry to the next area, where set.
	ce []byte
}

// rrChain returns the record's area and n continuation areas, each of a
// PX entry of a symlink of its index as its user, an NM entry of "a" and
// its index, an SL entry of "c" and its index, and the CE entry to the
// next first, second or last, as pos is 0, 1 or 2.
func rrChain(b *builder, n, pos int) []*rrArea {
	areas := make([]*rrArea, n+1)
	for i := range areas {
		a := &rrArea{off: 64, ents: [][]byte{
			pxEntry(sIFLNK|0o777, 1, uint32(i), 0),
			nmEntry(0, fmt.Sprintf("a%d", i)),
			slEntry(0, slComp(0, fmt.Sprintf("c%d", i))),
		}}
		if i < n {
			a.ents = slices.Insert(a.ents, []int{0, 2, 3}[pos], nil)
		}
		if i > 0 {
			a.block = b.alloc(1)
		}
		areas[i] = a
	}
	return areas
}

// rrSize returns the size of the area a, its CE entry included.
func rrSize(a *rrArea) int {
	n := 0
	for _, e := range a.ents {
		if e == nil {
			e = ceEntry(0, 0, 0)
		}
		n += len(e)
	}
	return n
}

// rrWrite writes the continuation areas of the chain areas, each CE
// entry of the size of the area it points to, and returns the record's
// system use area.
func rrWrite(b *builder, areas []*rrArea) []byte {
	var next []byte
	for i := len(areas) - 1; i >= 0; i-- {
		a := areas[i]
		var c []byte
		for _, e := range a.ents {
			if e == nil {
				e = a.ce
				if e == nil {
					nx := areas[i+1]
					e = ceEntry(nx.block, nx.off, uint32(len(next)))
				}
			}
			c = append(c, e...)
		}
		if i > 0 {
			b.put(a.block, int(a.off), c)
		}
		next = c
	}
	return next
}

// rrFill returns entries of a signature Linux doesn't know, of n bytes,
// none or at least 4.
func rrFill(n int) []byte {
	var b []byte
	for n > 0 {
		k := min(n, 200)
		if n-k > 0 && n-k < suspHeader {
			k = n - suspHeader
		}
		b = append(b, sue("XX", make([]byte, k-suspHeader)...)...)
		n -= k
	}
	return b
}

// rrJoin returns the parts prefix and 0 to n-1 joined.
func rrJoin(prefix string, n int) string {
	s := ""
	for i := range n {
		s += fmt.Sprintf("%s%d", prefix, i)
	}
	return s
}

// What Linux makes of a Rock Ridge name or symlink target.
const (
	// rrFull is of the parts of the areas taken.
	rrFull = iota
	// rrISO is of the name of the record, where the parse of the Rock
	// Ridge name stops.
	rrISO
	// rrHidden is of the entry left out, where the parse of its name
	// fails.
	rrHidden
	// rrEIO is of a target that fails, as damage.
	rrEIO
	// rrFailed is of the error of a read.
	rrFailed
)

// Which areas Linux takes the entries of.
const (
	rrAll = iota
	// rrThrough is of those up to that of the fault, which is taken.
	rrThrough
	// rrBefore is of those before that of the fault.
	rrBefore
)

// rrFault is a fault of a chain of system use areas, at the area at,
// and what Linux makes of the entry, from the kernel's rules.
type rrFault struct {
	label string
	// cont is of a fault of the continuation to the area at, which is
	// then at least 1.
	cont  bool
	apply func(b *builder, a []*rrArea, at int)
	// fail is of the reads of the block of the area at failing, once
	// only where once is set.
	fail, once bool
	// names and link are of the kinds above, and parts which areas the
	// attributes, and the name and the target where full, are of.
	names, link, parts int
}

const rrBS = 2048

// rrFaults are the faults of the matrix, as Linux's walk in rock.c takes
// them. A stop (rr->len < 3, an entry past the area, an RR or SP entry
// that ends the walk) makes get_rock_ridge_filename return 0, and the
// record's own name is used, and fails the symlink. A failure (the
// overflow check, rock_continue) makes the name -EIO, and the entry is
// left out, and fails the symlink. parse_rock_ridge_inode keeps what it
// took before either. A read that fails, other than as damage, fails what
// needs it.
var rrFaults = []rrFault{
	{label: "none", names: rrFull, link: rrFull, parts: rrAll},
	{label: "two CE", apply: func(b *builder, a []*rrArea, at int) {
		d := b.alloc(1)
		decoy := cat(pxEntry(sIFLNK|0o777, 1, 99, 0), nmEntry(0, "zz"), slEntry(0, slComp(0, "zz")))
		b.put(d, 0, decoy)
		ce := ceEntry(d, 0, uint32(len(decoy)))
		i := slices.IndexFunc(a[at].ents, func(e []byte) bool { return e == nil })
		if i < 0 {
			a[at].ents = append(a[at].ents, ce, ceEntry(0, 0, 0))
		} else {
			a[at].ents = slices.Insert(a[at].ents, i, ce)
		}
	}, names: rrFull, link: rrFull, parts: rrAll},
	{label: "last CE of extent 0", apply: appendAt(ceEntry(0, 0, 0)), names: rrFull, link: rrFull, parts: rrThrough},
	{label: "entry of 2 bytes", apply: appendAt([]byte{'X', 'X', 2, 1}), names: rrISO, link: rrEIO, parts: rrThrough},
	{label: "entry past the area", apply: appendAt(sueLen("XX", 4, 30)), names: rrISO, link: rrEIO, parts: rrThrough},
	{label: "2 bytes of padding", apply: appendAt(make([]byte, 2)), names: rrFull, link: rrFull, parts: rrAll},
	{label: "3 bytes of padding", apply: appendAt(make([]byte, 3)), names: rrISO, link: rrEIO, parts: rrThrough},
	{label: "overflow", apply: appendAt(sue("PX", 0, 0, 0, 0)), names: rrHidden, parts: rrThrough},
	{label: "overflow of 2 bytes", apply: appendAt([]byte{'P', 'X', 2, 1}), names: rrISO, link: rrEIO, parts: rrThrough},
	{label: "overflow past the area", apply: appendAt(sueLen("PX", 4, 40)), names: rrHidden, parts: rrThrough},
	{label: "RR of PX", apply: appendAt(sue("RR", 0x01)), names: rrISO, link: rrEIO, parts: rrAll},
	{label: "RR of NM", apply: appendAt(sue("RR", rrNM)), names: rrFull, link: rrEIO, parts: rrAll},
	{label: "RR of SL", apply: appendAt(sue("RR", rrSL)), names: rrISO, link: rrFull, parts: rrAll},
	{label: "RE", apply: appendAt(reEntry()), names: rrHidden, parts: rrThrough},
	{label: "SP of a wrong magic", apply: appendAt(sue("SP", 0, 0, 0)), names: rrISO, link: rrEIO, parts: rrThrough},
	{label: "area at the end of its block", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at].off = rrBS - suspHeader
		a[at].ents = [][]byte{sue("XX")}
	}, names: rrFull, link: rrFull, parts: rrBefore},
	{label: "offset past the last entry", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at-1].ce = ceEntry(a[at].block, rrBS-3, 3)
	}, names: rrHidden, parts: rrBefore},
	{label: "area of a whole block", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at].off = 0
		a[at].ents = append(a[at].ents, rrFill(rrBS-rrSize(a[at])))
	}, names: rrFull, link: rrFull, parts: rrAll},
	{label: "area of more than a block", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at-1].ce = ceEntry(a[at].block, 0, rrBS+1)
	}, names: rrHidden, parts: rrBefore},
	{label: "area to the end of its block", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at].ents = append(a[at].ents, rrFill(rrBS-int(a[at].off)-rrSize(a[at])))
	}, names: rrFull, link: rrFull, parts: rrAll},
	{label: "area past the end of its block", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at-1].ce = ceEntry(a[at].block, a[at].off, rrBS-a[at].off+1)
	}, names: rrHidden, parts: rrBefore},
	{label: "extent 0", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at-1].ce = ceEntry(0, 0, 10)
	}, names: rrFull, link: rrFull, parts: rrBefore},
	{label: "extent 0 of a bad offset", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at-1].ce = ceEntry(0, rrBS, 0)
	}, names: rrHidden, parts: rrBefore},
	{label: "last block of the volume", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at].block = b.alloc(1)
		b.volumeBlocks = a[at].block + 1
	}, names: rrFull, link: rrFull, parts: rrAll},
	{label: "past the volume", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at].block = b.alloc(1)
		b.volumeBlocks = a[at].block
	}, names: rrHidden, parts: rrBefore},
	{label: "past the image", cont: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at-1].ce = ceEntry(1<<20, 0, 100)
		b.volumeBlocks = 1 << 21
	}, names: rrHidden, parts: rrBefore},
	{label: "read error", cont: true, fail: true, names: rrFailed},
	{label: "read error once", cont: true, fail: true, once: true, names: rrFull, link: rrFull, parts: rrAll},
	{label: "read error after an overflow", cont: true, fail: true, apply: func(b *builder, a []*rrArea, at int) {
		a[at-1].ents = append(a[at-1].ents, sue("PX", 0, 0, 0, 0))
	}, names: rrHidden, parts: rrBefore},
}

// appendAt returns a fault of the entries es added to the end of the
// area.
func appendAt(es ...[]byte) func(b *builder, a []*rrArea, at int) {
	return func(_ *builder, a []*rrArea, at int) { a[at].ents = append(a[at].ents, es...) }
}

// sueLen returns an entry of the signature sig, of n bytes of fields
// and a length of length.
func sueLen(sig string, n int, length byte) []byte {
	e := sue(sig, make([]byte, n)...)
	e[2] = length
	return e
}

// rrImage returns an image of an entry of the record name "F.;1" and the
// chain areas.
func rrImage(b *builder, areas []*rrArea) []byte {
	su := rrWrite(b, areas)
	return b.image(rrRoot(&tnode{name: "F.;1", su: func(*tnode) []byte { return su }}))
}

// TestRockContinuations runs the parses of a Rock Ridge name, attributes
// and symlink target over a chain of continuation areas, of each fault
// at each area, of each place of the CE entries, and checks what they
// give as Linux's rock.c does.
func TestRockContinuations(t *testing.T) {
	const conts = 2
	for _, f := range rrFaults {
		for pos := range 3 {
			for at := range conts + 1 {
				if f.cont && at == 0 {
					continue
				}
				t.Run(fmt.Sprintf("%s/ce%d/area%d", f.label, pos, at), func(t *testing.T) {
					b := newBuilder(rrBS)
					a := rrChain(b, conts, pos)
					if f.apply != nil {
						f.apply(b, a, at)
					}
					img := rrImage(b, a)
					var r io.ReaderAt = bytes.NewReader(img)
					if f.fail {
						off := int64(a[at].block) * rrBS
						r = &failingReader{r: r, off: off, end: off + rrBS, err: errRead, once: f.once}
					}
					fsys, err := Open(r)
					if err != nil {
						t.Fatal(err)
					}
					if f.once {
						if _, err := fsys.ReadDir("."); !errors.Is(err, errRead) {
							t.Errorf("first ReadDir: %v", err)
						}
					}
					parts := map[int]int{rrAll: conts + 1, rrThrough: at + 1, rrBefore: at}[f.parts]
					rrCheck(t, fsys, f.names, f.link, parts)
				})
			}
		}
	}
}

// TestRockContinuationLoops checks chains of continuation areas, of
// which Linux reads 31 and fails the 32nd.
func TestRockContinuationLoops(t *testing.T) {
	for conts := maxContinuations - 2; conts <= maxContinuations+1; conts++ {
		t.Run(fmt.Sprint(conts), func(t *testing.T) {
			b := newBuilder(rrBS)
			fsys := open(t, rrImage(b, rrChain(b, conts, 1)))
			if conts < maxContinuations {
				rrCheck(t, fsys, rrFull, rrFull, conts+1)
			} else {
				rrCheck(t, fsys, rrHidden, 0, maxContinuations)
			}
		})
	}
}

// rrCheck checks what fsys gives of the entry of rrImage, its name and
// target of the kinds names and link, and its attributes and its name
// and target, where full, of the first parts areas.
func rrCheck(t *testing.T, fsys *FS, names, link, parts int) {
	t.Helper()
	full := rrJoin("a", parts)
	entries, err := fsys.ReadDir(".")
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	var name string
	switch names {
	case rrFailed:
		if !errors.Is(err, errRead) {
			t.Errorf("ReadDir: %q, %v", got, err)
		}
		for _, n := range []string{"f", rrJoin("a", 3)} {
			if _, err := fsys.Lstat(n); !errors.Is(err, errRead) {
				t.Errorf("Lstat(%q): %v", n, err)
			}
			if _, err := fsys.ReadLink(n); !errors.Is(err, errRead) {
				t.Errorf("ReadLink(%q): %v", n, err)
			}
		}
		return
	case rrHidden:
		if err != nil || len(got) != 0 {
			t.Errorf("ReadDir: %q, %v", got, err)
		}
		for _, n := range []string{"f", full, rrJoin("a", parts+1)} {
			if _, err := fsys.Lstat(n); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("Lstat(%q): %v", n, err)
			}
		}
		return
	case rrFull:
		name = full
	case rrISO:
		name = "f"
	}
	if err != nil || !slices.Equal(got, []string{name}) {
		t.Errorf("ReadDir: %q, %v, want %q", got, err, name)
	}
	info, err := fsys.Lstat(name)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	st := info.Sys().(*Stat)
	target := rrJoin("c", parts)
	if st.UID != uint32(parts-1) || st.UnixMode&sIFMT != sIFLNK || st.Size != int64(len(target)) {
		t.Errorf("uid %d, mode %#o, size %d, want %d, a symlink, %d", st.UID, st.UnixMode, st.Size, parts-1, len(target))
	}
	l, err := fsys.ReadLink(name)
	switch link {
	case rrFull:
		if err != nil || l != target {
			t.Errorf("ReadLink: %q, %v, want %q", l, err, target)
		}
	case rrEIO:
		if !errors.Is(err, ErrCorrupt) {
			t.Errorf("ReadLink: %q, %v", l, err)
		}
	}
}
