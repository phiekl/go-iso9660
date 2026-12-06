// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import "bytes"

// What an entry of a system use area leads to, as Linux's parsers take
// it: the next entry, the end of the parse, as Linux's "goto out", or its
// failure, as its "goto eio".
type suspAction int

const (
	suspNext suspAction = iota
	suspStop
	suspFail
)

// maxContinuations is how many continuation areas Linux reads of one
// record.
const maxContinuations = 32

// xaSize is the size of the CD-XA system use information, which Linux
// takes Rock Ridge entries to follow where an image has no SP entry.
const xaSize = 14

// suspHeader is the size of a system use entry's signature, length and
// version, before its fields.
const suspHeader = 4

// suspMin returns the smallest size of an entry of the signature sig,
// which Linux checks there is room for before reading its fields, as its
// rock_check_overflow.
func suspMin(sig string) int {
	n := 0
	switch sig {
	case "SP":
		n = 3
	case "CE":
		n = 24
	case "ER":
		n = 4
	case "RR":
		n = 1
	case "PX":
		n = 32
	case "PN":
		n = 16
	case "SL":
		n = 3
	case "NM":
		n = 1
	case "CL", "PL":
		n = 8
	case "TF":
		n = 1
	case "ZF":
		n = 12
	}
	return suspHeader + n
}

// susp calls fn with each system use entry of the directory record rec,
// and those of its continuation areas, until fn stops or fails, as Linux
// walks them. Each is given as the area from the entry on, of at least
// the entry's smallest size (see suspMin), and its length, which is in
// the area. xa skips the CD-XA information first. susp returns suspNext
// where all were walked. A continuation area that can't be read, other
// than of damage, fails the walk with the error.
func (f *FS) susp(rec []byte, xa bool, fn func(sig string, a []byte, n int) suspAction) (suspAction, error) {
	start := minRecord + int(rec[recNameLen])
	start += start & 1
	area := rec[min(start, len(rec)):]
	if f.rockSkip >= 0 {
		area = area[min(f.rockSkip, len(area)):]
	}
	if xa {
		area = area[min(xaSize, len(area)):]
	}
	var contExtent, contOff, contSize uint32
	for loops := 0; ; {
		for len(area) > 2 {
			n := int(area[2])
			if n < 3 {
				return suspStop, nil
			}
			sig := string(area[:2])
			if suspMin(sig) > len(area) {
				return suspFail, nil
			}
			if n > len(area) {
				return suspStop, nil
			}
			e := area
			area = area[n:]
			if sig == "CE" {
				contExtent, contOff, contSize = le32(e[4:]), le32(e[12:]), le32(e[20:])
			}
			if act := fn(sig, e, n); act != suspNext {
				return act, nil
			}
		}
		// As Linux's rock_continue.
		bs := uint32(f.bs)
		if contOff > bs-suspHeader || contSize > bs || contOff+contSize > bs {
			return suspFail, nil
		}
		if contExtent == 0 {
			return suspNext, nil
		}
		if int64(contExtent) >= f.zones<<(sectorBits-f.bits) {
			return suspFail, nil
		}
		if loops++; loops >= maxContinuations {
			return suspFail, nil
		}
		b, err := f.block(int64(contExtent))
		if err != nil {
			if unreadable(err) {
				return suspFail, nil
			}
			return suspFail, err
		}
		area = b[contOff : contOff+contSize]
		contExtent, contOff, contSize = 0, 0, 0
	}
}

// RR flags, of the Rock Ridge entries used.
const (
	rrNM = 0x08
	rrSL = 0x04
)

// nameMax is the longest Rock Ridge name, as Linux's NAME_MAX.
const nameMax = 255

// rockName returns the Rock Ridge name of the record rec, as Linux's
// get_rock_ridge_filename makes it, the NM entries' names joined, up to
// the first that makes it longer than nameMax. ok is false where it has
// none, and hide true where the entry isn't listed, as that of a
// directory relocated by a CL entry. err is of a continuation area that
// can't be read (see susp).
func (f *FS) rockName(rec []byte) (name string, ok, hide bool, err error) {
	var b []byte
	truncated := false
	act, err := f.susp(rec, false, func(sig string, a []byte, n int) suspAction {
		switch sig {
		case "RR":
			if a[4]&rrNM == 0 {
				return suspStop
			}
		case "SP":
			if a[4] != 0xbe || a[5] != 0xef {
				return suspStop
			}
		case "NM":
			flags := a[4]
			if truncated || n < 5 || flags&6 != 0 || flags&^1 != 0 {
				// Of names cut, too short, of "." or "..", or of
				// flags Linux doesn't know.
				break
			}
			part := a[5:n]
			if len(b)+len(part) > nameMax {
				truncated = true
				break
			}
			if i := bytes.IndexByte(part, 0); i >= 0 {
				part = part[:i]
			}
			b = append(b, part...)
		case "RE":
			hide = true
			return suspStop
		}
		return suspNext
	})
	switch {
	case err != nil:
		return "", false, false, err
	case hide || act == suspFail:
		// Linux fails the name, and leaves the entry out.
		return "", false, true, nil
	case act == suspStop || len(b) == 0:
		return "", false, false, nil
	}
	return string(b), true, false, nil
}

// TF flags, of the times recorded.
const (
	tfCreate     = 0x01
	tfModify     = 0x02
	tfAccess     = 0x04
	tfAttributes = 0x08
	tfLongForm   = 0x80
)

// zisofsMaxShift is the largest zisofs block size Linux reads, of 128
// KiB. A file of larger blocks is read as it is recorded.
const zisofsMaxShift = 17

// rockInode reads the Rock Ridge attributes of the record rec into n, as
// Linux's parse_rock_ridge_inode does, which takes what it read before a
// damaged entry. Where the image announces no Rock Ridge, it looks for
// them after CD-XA information too. It returns an error only of what
// can't be read, other than of damage.
func (f *FS) rockInode(rec []byte, n *inode, relocated bool) error {
	if err := f.rockAttrs(rec, n, relocated, false); err != nil {
		return err
	}
	if f.rockSkip < 0 && f.rock == 2 {
		return f.rockAttrs(rec, n, relocated, true)
	}
	return nil
}

func (f *FS) rockAttrs(rec []byte, n *inode, relocated, xa bool) error {
	slSize := int64(0)
	var relocErr error
	_, err := f.susp(rec, xa, func(sig string, a []byte, length int) suspAction {
		switch sig {
		case "SP":
			if a[4] != 0xbe || a[5] != 0xef {
				return suspStop
			}
			if !f.opened {
				f.rockSkip = int(a[6])
			}
		case "ER":
			if int(a[4])+8 > length {
				return suspStop
			}
			if !f.opened {
				f.rock = 1
			}
		case "PX":
			n.mode = uint16(le32(a[4:]))
			n.nlink = le32(a[12:])
			n.uid, n.gid = le32(a[20:]), le32(a[28:])
		case "PN":
			high, low := le32(a[4:]), le32(a[12:])
			// As Linux takes it, a device number in the low field
			// alone where the high one is unused, as some writers
			// record it, and its dev_t of 12 bits of major and 20
			// of minor.
			major, minor := high, low
			if low&^0xff != 0 && high == 0 {
				major, minor = low>>8, low&0xff
			}
			dev := major<<20 | minor
			n.major, n.minor = dev>>20, dev&0xfffff
		case "TF":
			f.rockTimes(a, length, n)
		case "SL":
			if !slLength(a, length, &slSize) {
				n.size = slSize
				return suspFail
			}
			n.size = slSize
		case "RE":
			return suspStop
		case "CL":
			var act suspAction
			act, relocErr = f.relocate(a, n, relocated)
			return act
		case "ZF":
			if a[4] != 'p' || a[5] != 'z' || a[7] > zisofsMaxShift {
				break
			}
			n.zisofs = true
			n.zHeader, n.zShift = uint(a[6]), uint(a[7])
			n.size = int64(le32(a[8:]))
		}
		return suspNext
	})
	if err != nil {
		return err
	}
	return relocErr
}

// rockTimes reads the times of the TF entry a, of length bytes, into n.
// Linux takes a creation time as the change time, as some writers record
// that there, unless one follows.
func (f *FS) rockTimes(a []byte, length int, n *inode) {
	flags := a[4]
	size := 7
	if flags&tfLongForm != 0 {
		size = 17
	}
	left := length - 5
	data := a[5:]
	next := func() ([]byte, bool) {
		if size > left {
			return nil, false
		}
		d := data[:size]
		data, left = data[size:], left-size
		return d, true
	}
	long := flags&tfLongForm != 0
	if flags&tfCreate != 0 {
		if d, ok := next(); ok {
			n.ctime = isoDate(d, long, true)
			n.btime = n.ctime
		}
	}
	if flags&tfModify != 0 {
		if d, ok := next(); ok {
			n.mtime = isoDate(d, long, false)
		}
	}
	if flags&tfAccess != 0 {
		if d, ok := next(); ok {
			n.atime = isoDate(d, long, false)
		}
	}
	if flags&tfAttributes != 0 {
		if d, ok := next(); ok {
			n.ctime = isoDate(d, long, true)
		}
	}
}

// relocate makes n the directory the CL entry a points to, as Linux
// does, which reads its attributes from that directory's own record.
// It returns an error only of what can't be read, other than of damage.
func (f *FS) relocate(a []byte, n *inode, relocated bool) (suspAction, error) {
	if relocated {
		// A relocated directory relocated again.
		return suspFail, nil
	}
	block := int64(le32(a[4:]))
	if block == n.block && n.off == 0 {
		return suspFail, nil
	}
	n.first.start = block
	r, err := f.inode(block, 0, true)
	if err != nil {
		if unreadable(err) {
			return suspStop, nil
		}
		return suspFail, err
	}
	n.mode, n.nlink, n.uid, n.gid = r.mode, r.nlink, r.uid, r.gid
	n.major, n.minor, n.size = r.major, r.minor, r.size
	n.mtime, n.atime, n.ctime, n.btime = r.mtime, r.atime, r.ctime, r.btime
	return suspNext, nil
}

// slLength adds to size the length of the target the SL entry a, of
// length bytes, adds to, as Linux counts it, and reports whether its
// components are in it.
func slLength(a []byte, length int, size *int64) bool {
	left := length - 5
	c := a[5:]
	for left > 1 {
		flags, n := c[0], int(c[1])
		if n+2 > left {
			return false
		}
		root := false
		switch flags &^ 1 {
		case 0:
			*size += int64(n)
		case 2:
			*size++
		case 4:
			*size += 2
		case 8:
			root = true
			*size++
		}
		left -= n + 2
		c = c[n+2:]
		if left < 2 {
			if a[4]&1 != 0 && flags&1 == 0 {
				*size++
			}
			break
		}
		if !root && flags&1 == 0 {
			*size++
		}
	}
	return true
}

// linkMax is the longest symlink target Linux reads, of a page less its
// terminating zero.
const linkMax = 4095

// rockLink returns the target of the symlink of the record rec, as
// Linux's rock_ridge_symlink_read_folio makes it from its SL entries.
func (f *FS) rockLink(n *inode) (string, error) {
	if f.rock == 0 {
		return "", errCorrupt("symlink without Rock Ridge")
	}
	b, err := f.block(n.block)
	if err != nil {
		return "", err
	}
	if int(b[n.off]) < minRecord || n.off+int(b[n.off]) > len(b) {
		return "", errCorrupt("symlink record runs past its block")
	}
	rec := b[n.off : n.off+int(b[n.off])]
	var link []byte
	failed := false
	act, err := f.susp(rec, false, func(sig string, a []byte, length int) suspAction {
		switch sig {
		case "RR":
			if a[4]&rrSL == 0 {
				return suspStop
			}
		case "SP":
			if a[4] != 0xbe || a[5] != 0xef {
				return suspStop
			}
		case "SL":
			if link, failed = slChunk(link, a, length); failed {
				return suspStop
			}
		}
		return suspNext
	})
	if err != nil {
		return "", err
	}
	if act != suspNext || len(link) == 0 {
		return "", errCorrupt("symlink at block %d offset %d", n.block, n.off)
	}
	// Linux ends the target at the size its attributes gave, and its
	// readlink and path walk at a zero byte, of strlen.
	if int64(len(link)) > n.size {
		link = link[:max(n.size, 0)]
	}
	if i := bytes.IndexByte(link, 0); i >= 0 {
		link = link[:i]
	}
	return string(link), nil
}

// slChunk appends to link the components of the SL entry a, of length
// bytes, as Linux's get_symlink_chunk, and reports whether they failed,
// as where they don't fit in the entry or in linkMax.
func slChunk(link, a []byte, length int) ([]byte, bool) {
	left := length - 5
	c := a[5:]
	room := func(k int) bool { return linkMax-len(link) >= k }
	for left > 1 {
		flags, n := c[0], int(c[1])
		if n+2 > left {
			return link, true
		}
		root := false
		switch flags &^ 1 {
		case 0:
			if !room(n) {
				return link, true
			}
			link = append(link, c[2:2+n]...)
		case 2:
			if !room(1) {
				return link, true
			}
			link = append(link, '.')
		case 4:
			if !room(2) {
				return link, true
			}
			link = append(link, '.', '.')
		case 8:
			if !room(1) {
				return link, true
			}
			root = true
			link = append(link, '/')
		}
		left -= n + 2
		c = c[n+2:]
		if left < 2 {
			if !root && a[4]&1 != 0 && flags&1 == 0 {
				if !room(1) {
					return link, true
				}
				link = append(link, '/')
			}
			break
		}
		if !root && flags&1 == 0 {
			if !room(1) {
				return link, true
			}
			link = append(link, '/')
		}
	}
	return link, false
}
