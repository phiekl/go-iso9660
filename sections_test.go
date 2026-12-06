// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import (
	"bytes"
	"io"
	"testing"
)

// A file of several sections, of its records laid out in its directory
// in a row, from the start of the next block or after empty blocks, as
// Linux reads it. The walk of the records from the first, of up to
// maxSections records and empty blocks, gives its size. Its data is
// mapped as isofs_get_blocks maps it, each section after the first found
// by reading its record, whose own walk gives the next.
func TestSectionLayouts(t *testing.T) {
	const bs = 2048
	// rec is a record of a section, of its size and of gap, which
	// places it after the one before, -1 in a row, 0 at the start of
	// the next block and k after k empty blocks. bad gives it Rock
	// Ridge entries of no file type.
	type rec struct {
		size uint32
		gap  int
		bad  bool
	}
	// recs returns n records of 2048 bytes in a row, the first at the
	// start of a block, but for sizes and gaps, and bad, if not -1.
	recs := func(n int, sizes map[int]uint32, gaps map[int]int, bad int) []rec {
		out := make([]rec, n)
		for i := range out {
			out[i] = rec{size: bs, gap: -1, bad: i == bad}
			if i == 0 {
				out[i].gap = 0
			}
			if s, ok := sizes[i]; ok {
				out[i].size = s
			}
			if g, ok := gaps[i]; ok {
				out[i].gap = g
			}
		}
		return out
	}
	// run is count bytes of v, as read, the bytes of section i being
	// i+1.
	type run struct {
		v     byte
		count int
	}
	whole := func(first, n int) []run {
		var out []run
		for i := range n {
			out = append(out, run{byte(first + i), bs})
		}
		return out
	}
	cases := []struct {
		name string
		recs []rec
		size int64
		// want is what is read, before an error where fails.
		want  []run
		fails bool
	}{
		{"in a row", recs(2, map[int]uint32{1: 100}, nil, -1), 2148, []run{{1, bs}, {2, 100}}, false},
		{"next block", recs(2, map[int]uint32{1: 100}, map[int]int{1: 0}, -1), 2148, []run{{1, bs}, {2, 100}}, false},
		{"an empty block", recs(2, map[int]uint32{1: 100}, map[int]int{1: 1}, -1), 2148, []run{{1, bs}, {2, 100}}, false},
		// The walk counts 99 empty blocks and two records, and stops
		// at the second, of its size.
		{"99 empty blocks", recs(2, map[int]uint32{1: 100}, map[int]int{1: 99}, -1), 2148, []run{{1, bs}, {2, 100}}, false},
		// The walk stops at the 100th empty block, which leaves the
		// first section the last.
		{"100 empty blocks", recs(2, map[int]uint32{1: 100}, map[int]int{1: 100}, -1), bs, []run{{1, bs}}, false},
		// A section of no whole block maps none, as the next follows.
		{"first of no whole block", recs(2, map[int]uint32{0: 1000}, nil, -1), 3048, []run{{2, 3048}}, false},
		{"101 sections", recs(101, map[int]uint32{100: 100}, nil, -1), 100*bs + 100, append(whole(1, 100), run{101, 100}), false},
		// The walk stops at the 101st record, and the data at it.
		{"102 sections", recs(102, nil, nil, -1), 101 * bs, whole(1, 101), false},
		// Its bytes are past its whole blocks, in the 102nd section,
		// which is past the 100 Linux maps after the first.
		{"102 sections, the 101st of no whole block", recs(102, map[int]uint32{100: 1000}, nil, -1), 100*bs + 1000, whole(1, 100), true},
		// The walk from the first stops at the 39th empty block after
		// the second, the second's own walk at the third.
		{"empty blocks past the walk", recs(3, map[int]uint32{1: 1000}, map[int]int{1: 60, 2: 60}, -1), 3048, []run{{1, bs}, {3, 1000}}, false},
		// The walk reads no Rock Ridge entries, and the mapping of the
		// second section reads its whole record.
		{"a section of no file type", recs(3, map[int]uint32{2: 100}, nil, 1), 2*bs + 100, []run{{1, bs}}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := newBuilder(bs)
			// The data of each section, of two blocks, for the last
			// to run on.
			data := b.alloc(2 * len(c.recs))
			for i := range c.recs {
				b.put(data+uint32(2*i), 0, bytes.Repeat([]byte{byte(i + 1)}, 2*bs))
			}
			blocks := 2 + len(c.recs)/32
			for _, r := range c.recs {
				if r.gap >= 0 {
					blocks += r.gap + 1
				}
			}
			root := rrRoot(&tnode{name: "FILE.;1", recs: func(*tnode) [][]byte {
				var out [][]byte
				for i, r := range c.recs {
					if r.gap >= 0 {
						out = append(out, nil)
						for range r.gap {
							out = append(out, nil)
						}
					}
					flags := byte(flagMultiple)
					if i == len(c.recs)-1 {
						flags = 0
					}
					// Of 64 bytes, 32 to a block, the system use
					// area of none.
					su := make([]byte, 24)
					if r.bad {
						su = pxEntry(0, 1, 0, 0)
					}
					out = append(out, record([]byte("FILE.;1"), data+uint32(2*i), r.size, flags, [7]byte{}, su))
				}
				return out
			}})
			root.dirBlocks = blocks
			img := b.image(root)
			fsys := open(t, img)
			entries, err := fsys.ReadDir(".")
			if err != nil || len(entries) != 1 || entries[0].Name() != "file" {
				t.Fatalf("entries %v, %v", entries, err)
			}
			info, err := entries[0].Info()
			if err != nil || info.Size() != c.size {
				t.Fatalf("info %v, %v, want a size of %d", info, err, c.size)
			}
			var want []byte
			for _, r := range c.want {
				want = append(want, bytes.Repeat([]byte{r.v}, r.count)...)
			}
			f, err := fsys.Open("file")
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			got, err := io.ReadAll(f)
			if !bytes.Equal(got, want) || (err != nil) != c.fails {
				t.Errorf("read %d bytes, %v, want %d, failing %v", len(got), err, len(want), c.fails)
			}
			x, err := entries[0].(*DirEntry).Extents()
			if (err != nil) != c.fails {
				t.Fatalf("extents %v, %v", x, err)
			}
			if err == nil {
				var at []byte
				for _, e := range x {
					at = append(at, img[e.Offset:e.Offset+e.Size]...)
				}
				if !bytes.Equal(at, want) {
					t.Errorf("extents %v of other bytes than read", x)
				}
			}
			// A read of the last byte read finds the sections the
			// reads before found.
			if !c.fails && len(want) > 0 {
				one := make([]byte, 1)
				ra := f.(io.ReaderAt)
				if n := testing.AllocsPerRun(10, func() {
					_, _ = ra.ReadAt(one, int64(len(want)-1))
				}); n != 0 {
					t.Errorf("a read of the last byte allocates %v times", n)
				}
			}
			// The fuzz checker agrees.
			dir, err := fsys.Open(".")
			if err != nil {
				t.Fatal(err)
			}
			w := &walker{t: t, fsys: fsys, img: img, dirs: map[uint64]bool{}}
			w.dir(dir, "")
		})
	}
}

// TestSectionOne checks a file of one section is mapped without keeping
// its section.
func TestSectionOne(t *testing.T) {
	f := &FS{}
	n := &inode{first: section{start: 5, blocks: 1}}
	if allocs := testing.AllocsPerRun(10, func() {
		n.mapped = nil
		if start, run, err := f.mapRun(n, 3); start != 8 || run != -1 || err != nil {
			t.Fatalf("mapped to %d, %d, %v", start, run, err)
		}
	}); allocs != 0 {
		t.Errorf("mapping allocates %v times", allocs)
	}
}
