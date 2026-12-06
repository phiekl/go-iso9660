// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import (
	"encoding/binary"
	"fmt"
	"time"
	"unicode/utf16"
)

// This file builds images for tests, of structures xorriso doesn't
// write, as sections and relocations, and of damage.

// tnode is a file or directory of an image built. Its record in its
// parent's directory is made of its fields, unless recs is set, which
// gives the records whole, of the blocks layout gives it, a nil one
// leaving the rest of the block empty.
type tnode struct {
	// name is the recorded name, as "FILE.TXT;1".
	name string
	dir  bool
	// flags are added to those of a directory.
	flags byte
	// su is the system use area of its record, and dotSU that of a
	// directory's "." record, made with the blocks layout gives them.
	su    func(n *tnode) []byte
	dotSU func(n *tnode) []byte
	data  []byte
	// size overrides the size recorded, where set.
	size     *uint32
	date     [7]byte
	children []*tnode
	recs     func(n *tnode) [][]byte
	// dirBlocks overrides the blocks of a directory, where set.
	dirBlocks int

	// extent and dirSize are set by layout.
	extent  uint32
	dirSize uint32
	parent  *tnode
}

// builder makes an image of a tree of tnodes.
type builder struct {
	bs     int
	blocks [][]byte
	// joliet is a Joliet tree, if any, as names of UCS-2.
	joliet *tnode
	// noPrimary leaves out the primary volume descriptor.
	noPrimary bool
	// volumeBlocks overrides the volume space size recorded.
	volumeBlocks uint32
	// label is the volume identifier.
	label string
}

func newBuilder(bs int) *builder {
	b := &builder{bs: bs, label: "TEST"}
	// The system area and three descriptors, of 2048 bytes each.
	b.alloc((firstDescriptor + 3) * sectorSize / bs)
	return b
}

// alloc appends n blocks and returns the first.
func (b *builder) alloc(n int) uint32 {
	first := len(b.blocks)
	for range n {
		b.blocks = append(b.blocks, make([]byte, b.bs))
	}
	return uint32(first)
}

// put writes data at block, spanning blocks.
func (b *builder) put(block uint32, off int, data []byte) {
	pos := int(block)*b.bs + off
	for len(data) > 0 {
		blk, in := pos/b.bs, pos%b.bs
		for blk >= len(b.blocks) {
			b.alloc(1)
		}
		n := copy(b.blocks[blk][in:], data)
		data = data[n:]
		pos += n
	}
}

func both16(v uint16) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint16(b, v)
	binary.BigEndian.PutUint16(b[2:], v)
	return b
}

func both32(v uint32) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b, v)
	binary.BigEndian.PutUint32(b[4:], v)
	return b
}

// record returns a directory record.
func record(name []byte, extent, size uint32, flags byte, date [7]byte, su []byte) []byte {
	n := minRecord + len(name)
	n += n & 1
	n += len(su)
	if n > 255 {
		panic(fmt.Sprintf("record of %d bytes", n))
	}
	r := make([]byte, n)
	r[recLen] = byte(n)
	copy(r[recExtent:], both32(extent))
	copy(r[recSize:], both32(size))
	copy(r[recDate:], date[:])
	r[recFlags] = flags
	copy(r[28:], both16(1))
	r[recNameLen] = byte(len(name))
	copy(r[recName:], name)
	copy(r[n-len(su):], su)
	return r
}

// layout gives the tree under n blocks, directories first, of one block
// each unless their records need more.
func (b *builder) layout(n *tnode) {
	if n.dir {
		size := 2 * (minRecord + 1)
		for _, c := range n.children {
			c.parent = n
			// An estimate, as names and system use areas can't be
			// made yet. Two blocks for each 1000 bytes is plenty.
			size += minRecord + len(c.name) + 1 + 255
		}
		blocks := (size + b.bs - 1) / b.bs
		if n.dirBlocks > 0 {
			blocks = n.dirBlocks
		}
		n.extent = b.alloc(blocks)
		n.dirSize = uint32(blocks * b.bs)
		for _, c := range n.children {
			b.layout(c)
		}
		return
	}
	if n.recs == nil && len(n.data) > 0 {
		n.extent = b.alloc((len(n.data) + b.bs - 1) / b.bs)
		b.put(n.extent, 0, n.data)
	}
}

// records returns the records of n in its parent's directory.
func (b *builder) records(n *tnode) [][]byte {
	var su []byte
	if n.su != nil {
		su = n.su(n)
	}
	size := uint32(len(n.data))
	flags := n.flags
	if n.dir {
		size = n.dirSize
		flags |= flagDir
	}
	if n.size != nil {
		size = *n.size
	}
	return [][]byte{record([]byte(n.name), n.extent, size, flags, n.date, su)}
}

// writeDirs writes the directories of the tree under n.
func (b *builder) writeDirs(n *tnode) {
	if !n.dir {
		return
	}
	var dotSU []byte
	if n.dotSU != nil {
		dotSU = n.dotSU(n)
	}
	parent := n.parent
	if parent == nil {
		parent = n
	}
	recs := [][]byte{
		record([]byte{0}, n.extent, n.dirSize, flagDir, n.date, dotSU),
		record([]byte{1}, parent.extent, parent.dirSize, flagDir, parent.date, nil),
	}
	for _, c := range n.children {
		if c.recs != nil {
			recs = append(recs, c.recs(c)...)
		} else {
			recs = append(recs, b.records(c)...)
		}
	}
	block, off := n.extent, 0
	for _, r := range recs {
		if r == nil {
			block++
			off = 0
			continue
		}
		if off+len(r) > b.bs {
			block++
			off = 0
		}
		if (block-n.extent+1)*uint32(b.bs) > n.dirSize {
			panic(fmt.Sprintf("directory %q overflows", n.name))
		}
		b.put(block, off, r)
		off += len(r)
	}
	for _, c := range n.children {
		b.writeDirs(c)
	}
}

// image lays out root, and the Joliet tree, if any, and returns the
// image.
func (b *builder) image(root *tnode) []byte {
	b.layout(root)
	if b.joliet != nil {
		b.layout(b.joliet)
	}
	b.writeDirs(root)
	if b.joliet != nil {
		b.writeDirs(b.joliet)
	}
	blocks := uint32(len(b.blocks))
	if b.volumeBlocks != 0 {
		blocks = b.volumeBlocks
	}
	sector := uint32(firstDescriptor)
	if !b.noPrimary {
		b.put(sector*sectorSize/uint32(b.bs), 0, b.descriptor(vdPrimary, root, blocks))
		sector++
	}
	if b.joliet != nil {
		b.put(sector*sectorSize/uint32(b.bs), 0, b.descriptor(vdSupplementary, b.joliet, blocks))
		sector++
	}
	b.put(sector*sectorSize/uint32(b.bs), 0, append([]byte{vdEnd}, "CD001\x01"...))
	out := make([]byte, 0, len(b.blocks)*b.bs)
	for _, blk := range b.blocks {
		out = append(out, blk...)
	}
	return out
}

// descriptor returns a volume descriptor of the type typ and the root.
func (b *builder) descriptor(typ byte, root *tnode, blocks uint32) []byte {
	d := make([]byte, sectorSize)
	d[0] = typ
	copy(d[1:], "CD001\x01")
	label := []byte(fmt.Sprintf("%-32s", b.label))
	if typ == vdSupplementary {
		copy(d[88:], "%/E")
		label = ucs2Bytes(fmt.Sprintf("%-16s", b.label))
	}
	copy(d[40:72], label)
	copy(d[80:], both32(blocks))
	copy(d[120:], both16(1))
	copy(d[124:], both16(1))
	copy(d[128:], both16(uint16(b.bs)))
	copy(d[156:], record([]byte{0}, root.extent, root.dirSize, flagDir, root.date, nil))
	d[881] = 1
	return d
}

func ucs2Bytes(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.BigEndian.AppendUint16(b, u)
	}
	return b
}

// System use entries.

func sue(sig string, data ...byte) []byte {
	return append([]byte{sig[0], sig[1], byte(4 + len(data)), 1}, data...)
}

func cat(parts ...[]byte) []byte {
	var b []byte
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

func spEntry(skip byte) []byte { return sue("SP", 0xbe, 0xef, skip) }

func erEntry() []byte {
	id := "RRIP_1991A"
	return sue("ER", cat([]byte{byte(len(id)), 0, 0, 1}, []byte(id))...)
}

func pxEntry(mode, nlink, uid, gid uint32) []byte {
	return sue("PX", cat(both32(mode), both32(nlink), both32(uid), both32(gid))...)
}

func nmEntry(flags byte, name string) []byte {
	return sue("NM", cat([]byte{flags}, []byte(name))...)
}

func slComp(flags byte, text string) []byte {
	return cat([]byte{flags, byte(len(text))}, []byte(text))
}

func slEntry(flags byte, comps ...[]byte) []byte {
	return sue("SL", cat(append([][]byte{{flags}}, comps...)...)...)
}

func tfEntry(flags byte, times ...[]byte) []byte {
	return sue("TF", cat(append([][]byte{{flags}}, times...)...)...)
}

func ceEntry(block, off, size uint32) []byte {
	return sue("CE", cat(both32(block), both32(off), both32(size))...)
}

func clEntry(block uint32) []byte { return sue("CL", both32(block)...) }
func reEntry() []byte             { return sue("RE") }

func pnEntry(high, low uint32) []byte { return sue("PN", cat(both32(high), both32(low))...) }

func zfEntry(header, shift byte, size uint32) []byte {
	return sue("ZF", cat([]byte{'p', 'z', header, shift}, both32(size))...)
}

// shortDate returns the 7 byte date of t, of the offset tz in 15 minutes.
func shortDate(t time.Time, tz int8) [7]byte {
	t = t.Add(time.Duration(tz) * 15 * time.Minute).UTC()
	return [7]byte{byte(t.Year() - 1900), byte(t.Month()), byte(t.Day()), byte(t.Hour()), byte(t.Minute()), byte(t.Second()), byte(tz)}
}

func dateBytes(t time.Time, tz int8) []byte {
	d := shortDate(t, tz)
	return d[:]
}

// longDate returns the 17 byte date of t, in UTC.
func longDate(t time.Time) []byte {
	t = t.UTC()
	s := fmt.Sprintf("%04d%02d%02d%02d%02d%02d%02d", t.Year(), t.Month(), t.Day(), t.Hour(), t.Minute(), t.Second(), t.Nanosecond()/10_000_000)
	return append([]byte(s), 0)
}

// rrRoot returns a root directory of Rock Ridge, its "." record of SP,
// ER and a mode, and of the children.
func rrRoot(children ...*tnode) *tnode {
	return &tnode{dir: true, children: children, dotSU: func(*tnode) []byte {
		return cat(spEntry(0), pxEntry(sIFDIR|0o755, 2, 0, 0), erEntry())
	}}
}

// rrFile returns a file of Rock Ridge name and mode.
func rrFile(name string, mode uint32, data string) *tnode {
	return &tnode{name: isoUpper(name), data: []byte(data), su: func(*tnode) []byte {
		return cat(pxEntry(mode, 1, 1000, 1000), nmEntry(0, name))
	}}
}

// rrDir returns a directory of Rock Ridge name.
func rrDir(name string, children ...*tnode) *tnode {
	return &tnode{name: isoUpper(name), dir: true, children: children,
		su: func(*tnode) []byte { return nmEntry(0, name) },
		dotSU: func(*tnode) []byte {
			return pxEntry(sIFDIR|0o755, 2, 1000, 1000)
		}}
}

// isoUpper returns an ISO 9660 name for name, uppercase.
func isoUpper(name string) string {
	b := []byte(name)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = c - 0x20
		case c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.':
		default:
			b[i] = '_'
		}
	}
	return string(b)
}
