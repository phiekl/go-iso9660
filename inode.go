// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import (
	"fmt"
	"sort"
	"sync"
	"time"
)

// A directory record's fields, by their offsets.
const (
	recLen        = 0
	recXattrLen   = 1
	recExtent     = 2
	recSize       = 10
	recDate       = 18
	recFlags      = 25
	recInterleave = 27
	recNameLen    = 32
	recName       = 33
	// minRecord is the size of a record of no name.
	minRecord = 33
)

// Flags of a directory record.
const (
	flagHidden     = 0x01
	flagDir        = 0x02
	flagAssociated = 0x04
	flagMultiple   = 0x80
)

// Unix file types and permissions, as Rock Ridge records them.
const (
	sIFMT   = 0o170000
	sIFSOCK = 0o140000
	sIFLNK  = 0o120000
	sIFREG  = 0o100000
	sIFBLK  = 0o060000
	sIFDIR  = 0o040000
	sIFCHR  = 0o020000
	sIFIFO  = 0o010000
)

// maxSections is how many sections of a file Linux reads, and how many
// empty blocks it passes over between them.
const maxSections = 100

// section is a part of a file's data, of blocks from start, and where
// the record of the part after it is, as Linux's i_next_section_block
// and i_next_section_offset, nextBlock 0 where there is none.
type section struct {
	start     int64
	blocks    int64
	nextBlock int64
	nextOff   int
}

// inode is an entry, as Linux reads it from the directory record at
// block and off.
type inode struct {
	block int64
	off   int
	mode  uint16
	nlink uint32
	uid   uint32
	gid   uint32
	major uint32
	minor uint32
	size  int64
	// mtime, atime and ctime are Linux's, btime the creation time Rock
	// Ridge records, if any.
	mtime, atime, ctime, btime time.Time
	// first is the first section of the data, of the record's own
	// extent and size. The last section runs on to the end of the
	// image, as Linux reads it whatever its recorded size.
	first section
	// mapped is the sections mapRun has found, from the first, as Linux
	// keeps the inode of each.
	mapMu  sync.Mutex
	mapped []mapped
	// interleaved is of a file recorded in interleaved units, which
	// Linux reads as empty.
	interleaved bool
	hidden      bool
	// zisofs is of a file compressed with zisofs, of a header of
	// zHeader words and blocks of 1<<zShift bytes.
	zisofs  bool
	zHeader uint
	zShift  uint
}

func (n *inode) isDir() bool { return n.mode&sIFMT == sIFDIR }

// ino returns the inode number Linux gives the entry, of where its
// record is.
func (n *inode) ino(bits uint) uint64 {
	return uint64(n.block)<<(bits-5) | uint64(n.off>>5)
}

// record returns the directory record at block and off, the rest of it
// from the next block where it runs into it, as Linux reads an inode's.
func (f *FS) record(block int64, off int) ([]byte, error) {
	if off < 0 || int64(off) >= f.bs {
		return nil, errCorrupt("record offset %d", off)
	}
	b, err := f.block(block)
	if err != nil {
		return nil, err
	}
	n := int(b[off])
	if n < minRecord {
		return nil, errCorrupt("directory record of %d bytes in block %d", n, block)
	}
	if off+n <= len(b) {
		return b[off : off+n], nil
	}
	next, err := f.block(block + 1)
	if err != nil {
		return nil, err
	}
	rec := append(append([]byte(nil), b[off:]...), next[:off+n-len(b)]...)
	return rec, nil
}

// inode reads the entry of the record at block and off, as Linux's
// isofs_read_inode does. relocated is of the directory a Rock Ridge CL
// entry points to.
func (f *FS) inode(block int64, off int, relocated bool) (*inode, error) {
	rec, err := f.record(block, off)
	if err != nil {
		return nil, err
	}
	n := &inode{block: block, off: off, nlink: 1}
	flags := rec[recFlags]
	n.mode = sIFREG | 0o555
	if flags&flagDir != 0 {
		n.mode = sIFDIR | 0o555
	}
	n.hidden = flags&flagHidden != 0
	n.first = section{
		start:  int64(le32(rec[recExtent:])) + int64(rec[recXattrLen]),
		blocks: int64(le32(rec[recSize:])) >> f.bits,
	}
	if flags&flagMultiple != 0 {
		n.size, n.first.nextBlock, n.first.nextOff, err = f.level3(block, off)
		if err != nil {
			return nil, err
		}
	} else {
		n.size = int64(le32(rec[recSize:]))
	}
	if rec[recInterleave] != 0 {
		n.interleaved = true
		n.size = 0
	}
	t := isoDate(rec[recDate:recDate+7], false, true)
	n.mtime, n.atime, n.ctime = t, t, t
	if f.rock != 0 {
		if err := f.rockInode(rec, n, relocated); err != nil {
			return nil, err
		}
	}
	switch n.mode & sIFMT {
	case sIFREG, sIFDIR, sIFLNK, sIFCHR, sIFBLK, sIFIFO, sIFSOCK:
	default:
		return nil, errCorrupt("file type %#o", n.mode&sIFMT)
	}
	return n, nil
}

// level3 walks the records of a file of several sections from its
// first, at block and off, as Linux's isofs_read_level3_size does, to
// the record of the last or to maxSections records and empty blocks. It
// returns the sum of their sizes, and where the record after the first
// is, block 0 where there is none.
func (f *FS) level3(block int64, off int) (size, nextBlock int64, nextOff int, err error) {
	more := false
	for i := 0; ; {
		b, err := f.block(block)
		if err != nil {
			return 0, 0, 0, err
		}
		if off >= len(b) || b[off] == 0 {
			if off == 0 {
				if i++; i > maxSections {
					return size, nextBlock, nextOff, nil
				}
			}
			block++
			off = 0
			continue
		}
		rec, err := dirRecord(b, off)
		if err != nil {
			return 0, 0, 0, errCorrupt("%v in block %d", err, block)
		}
		if more && nextBlock == 0 {
			nextBlock, nextOff = block, off
		}
		off += len(rec)
		size += int64(le32(rec[recSize:]))
		more = rec[recFlags]&flagMultiple != 0
		if i++; i > maxSections || !more {
			return size, nextBlock, nextOff, nil
		}
	}
}

// dirRecord returns the directory record at off in the block b, which
// must be in it whole, as Linux's isofs_dir_record_valid checks, or what
// is wrong with it, which the caller says is of a corrupt file system.
func dirRecord(b []byte, off int) ([]byte, error) {
	if off > len(b) || len(b)-off < minRecord {
		return nil, fmt.Errorf("directory record at %d runs past its block", off)
	}
	n := int(b[off])
	nameLen := int(b[off+recNameLen])
	if n < minRecord || nameLen > n-minRecord {
		return nil, fmt.Errorf("directory record of %d bytes and a name of %d", n, nameLen)
	}
	if n > len(b)-off {
		return nil, fmt.Errorf("directory record at %d runs past its block", off)
	}
	return b[off : off+n], nil
}

// pageSize is the size of the pages of Linux's page cache, of most
// architectures, up to the end of which it reads a file's blocks.
const pageSize = 4096

// mapped is a section of a file's data, of the blocks from base.
type mapped struct {
	section
	base int64
}

// mapRun returns where block blk of the data of n is in the image, as
// Linux's isofs_get_blocks maps it, and how many blocks in a row from it
// are of its section, -1 of the last, which runs on. Linux finds each
// section after the first by reading its record, whose own walk of the
// records after it gives the next, and mapRun does the same. It keeps
// the sections it finds, as Linux keeps the inode of each.
func (f *FS) mapRun(n *inode, blk int64) (start, run int64, err error) {
	if n.first.nextBlock == 0 {
		return n.first.start + blk, -1, nil
	}
	n.mapMu.Lock()
	defer n.mapMu.Unlock()
	if n.mapped == nil {
		n.mapped = []mapped{{section: n.first}}
	}
	past := func(m mapped) bool { return m.nextBlock != 0 && blk >= m.base+m.blocks }
	i := sort.Search(len(n.mapped), func(i int) bool { return !past(n.mapped[i]) })
	for i == len(n.mapped) {
		last := n.mapped[i-1]
		next, err := f.inode(last.nextBlock, last.nextOff, false)
		if err != nil {
			return 0, 0, err
		}
		if i > maxSections {
			return 0, 0, errCorrupt("block %d past %d sections", blk, maxSections)
		}
		m := mapped{section: next.first, base: last.base + last.blocks}
		n.mapped = append(n.mapped, m)
		if past(m) {
			i++
		}
	}
	m := n.mapped[i]
	if m.nextBlock == 0 {
		return m.start + blk - m.base, -1, nil
	}
	return m.start + blk - m.base, m.base + m.blocks - blk, nil
}

// dataAt reads the data of n at off, as mapRun maps it. Linux reads no
// block of a file past the one the byte pageSize-1 past its size falls
// in, as of a zisofs file's table of where its streams are, and neither
// does dataAt. It reads the blocks in a row at once, and returns how
// many bytes it read, before an error too.
func (f *FS) dataAt(n *inode, b []byte, off int64) (int, error) {
	last := (n.size + pageSize - 1) >> f.bits
	done := 0
	for len(b) > 0 {
		blk, in := off>>f.bits, off&(f.bs-1)
		if blk > last {
			return done, errCorrupt("block %d of a file of %d bytes", blk, n.size)
		}
		start, run, err := f.mapRun(n, blk)
		if err != nil {
			return done, err
		}
		if run < 0 || run > last-blk+1 {
			run = last - blk + 1
		}
		want := min(int64(len(b)), run<<f.bits-in)
		k, err := readAt(f.r, b[:want], start<<f.bits+in)
		done += k
		if err != nil {
			return done, err
		}
		b = b[want:]
		off += want
	}
	return done, nil
}

// extents returns where the bytes of n from 0 to size are in the image,
// as offsets and lengths, those in a row merged, or the error of mapping
// them.
func (f *FS) extents(n *inode, size int64) ([]Extent, error) {
	var out []Extent
	for blk := int64(0); blk<<f.bits < size; {
		start, run, err := f.mapRun(n, blk)
		if err != nil {
			return nil, err
		}
		length := size - blk<<f.bits
		if run >= 0 {
			length = min(length, run<<f.bits)
		}
		if k := len(out) - 1; k >= 0 && out[k].Offset+out[k].Size == start<<f.bits {
			out[k].Size += length
		} else {
			out = append(out, Extent{Offset: start << f.bits, Size: length})
		}
		if run < 0 {
			break
		}
		blk += run
	}
	return out, nil
}

// isoDate returns the time of an ISO 9660 date, of 7 bytes, or of 17
// characters where long, as Linux's iso_date makes it: the offset from
// UTC taken only where of 13 hours or less, and the fields not checked.
// Characters other than digits count as their distance from '0', in
// Linux's integer types. The hundredths wrap at 32 bits as Linux's int
// does. Linux's inode keeps the nanoseconds of a change time as they
// come, and of other times in 32 bits unsigned, a second or more where
// negative.
func isoDate(p []byte, long, change bool) time.Time {
	var year, month, day, hour, minute, second, nsec int32
	var tz int8
	if long {
		d := func(i int) int32 { return int32(p[i]) - '0' }
		year = d(0)*1000 + d(1)*100 + d(2)*10 + d(3)
		month = d(4)*10 + d(5)
		day = d(6)*10 + d(7)
		hour = d(8)*10 + d(9)
		minute = d(10)*10 + d(11)
		second = d(12)*10 + d(13)
		nsec = (d(14)*10 + d(15)) * 10_000_000
		tz = int8(p[16])
	} else {
		year = int32(p[0]) + 1900
		month, day = int32(p[1]), int32(p[2])
		hour, minute, second = int32(p[3]), int32(p[4]), int32(p[5])
		tz = int8(p[6])
	}
	ns := int64(uint32(nsec))
	if change {
		ns = int64(nsec)
	}
	if year < 1 {
		return time.Unix(0, ns).UTC()
	}
	sec := mktime64(uint32(year), uint32(month), uint32(day), uint32(hour), uint32(minute), uint32(second))
	if tz >= -52 && tz <= 52 {
		sec -= int64(tz) * 15 * 60
	}
	return time.Unix(sec, ns).UTC()
}

// mktime64 returns the seconds since 1970 of a date, as Linux's mktime64
// counts them, which takes fields out of their ranges as they come and
// counts days in 32 bits.
func mktime64(year, mon, day, hour, minute, sec uint32) int64 {
	if mon -= 2; int32(mon) <= 0 {
		mon += 12
		year--
	}
	days := int64(year/4-year/100+year/400+367*mon/12+day) + int64(year*365) - 719499
	return ((days*24+int64(hour))*60+int64(minute))*60 + int64(sec)
}

// Extent is a part of a file's data, as where it is in the image.
type Extent struct {
	// Offset is where the part starts in the image, in bytes.
	Offset int64
	// Size is the part's size in bytes.
	Size int64
}
