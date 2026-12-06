// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package iso9660 reads ISO 9660 file systems, as of CD and DVD images,
// with their Rock Ridge and Joliet extensions and zisofs compression, as
// Linux's isofs mounts them by default, and checks them by its rules.
package iso9660

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"unicode/utf16"
)

var (
	// ErrNotISO9660 is returned by Open for what isn't an ISO 9660 file
	// system, or one whose volume descriptors Linux rejects.
	ErrNotISO9660 = errors.New("not an ISO 9660 file system")
	// ErrCorrupt is returned for a file system whose structures are
	// damaged, as a directory record that runs past its block.
	ErrCorrupt = errors.New("corrupt ISO 9660 file system")
)

func errNotISO9660(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrNotISO9660, fmt.Sprintf(format, args...))
}

func errCorrupt(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrCorrupt, fmt.Sprintf(format, args...))
}

// Volume descriptors are in sectors of 2048 bytes, whatever the logical
// block size, from sector 16. Linux looks for them up to sector 99.
const (
	sectorSize      = 2048
	sectorBits      = 11
	firstDescriptor = 16
	lastDescriptor  = 99
)

// Volume descriptor types.
const (
	vdPrimary       = 1
	vdSupplementary = 2
	vdEnd           = 255
)

// standardID is the identifier of every ISO 9660 volume descriptor, and
// highSierraID that of High Sierra's, its predecessor, at offset 9.
const (
	standardID   = "CD001"
	highSierraID = "CDROM"
)

// DetectSize is how much of the start of an image Detect needs, up to and
// including the first volume descriptor's identifier.
const DetectSize = firstDescriptor*sectorSize + 6

// Detect reports whether head, the start of an image, is an ISO 9660 file
// system, by the identifier of its first volume descriptor, which is at
// 32 KiB. It needs DetectSize bytes.
func Detect(head []byte) bool {
	if len(head) < DetectSize {
		return false
	}
	d := head[firstDescriptor*sectorSize:]
	return string(d[1:6]) == standardID
}

// FS is an ISO 9660 file system, read through an io.ReaderAt. It is safe
// for concurrent use.
type FS struct {
	r io.ReaderAt
	// bs is the logical block size, of 1024 or 2048 bytes, and bits its
	// logarithm.
	bs   int64
	bits uint
	// zones is the volume's size, in sectors of 2048 bytes, as Linux
	// takes it, which limits where Rock Ridge continuations can be.
	zones int64
	// rock is 0 where Rock Ridge isn't read, 1 where the root directory
	// says it is used and 2 where it is read but unannounced, as Linux's
	// s_rock. rockSkip is the bytes of each record's system use area
	// before its Rock Ridge entries, or -1 where the root has none.
	rock     int
	rockSkip int
	// joliet is the Joliet level of the names, 0 of none.
	joliet int
	root   *inode
	label  string
	// opened is set once Open has read the root directory, after which
	// the fields above don't change.
	opened bool

	mu    sync.Mutex
	cache blockCache

	listMu   sync.Mutex
	listings listingCache
}

// Open reads the volume descriptors and the root directory of the file
// system in r, and opens no files itself. It uses the first primary
// volume descriptor, and the Joliet one, if any, where the image has no
// Rock Ridge, as Linux does. High Sierra images return ErrNotISO9660.
func Open(r io.ReaderAt) (*FS, error) {
	f := &FS{r: r, rock: 2, rockSkip: -1}
	var pri, joliet []byte
	for s := int64(firstDescriptor); s <= lastDescriptor; s++ {
		d := make([]byte, sectorSize)
		if _, err := readAt(r, d, s*sectorSize); err != nil {
			// As Linux, which fails to mount once a descriptor can't
			// be read, before the terminator.
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, errNotISO9660("volume descriptors run past the end")
			}
			return nil, err
		}
		if string(d[1:6]) != standardID {
			if string(d[9:14]) == highSierraID {
				return nil, errNotISO9660("High Sierra, which is not read")
			}
			continue
		}
		if d[0] == vdEnd {
			break
		}
		if d[0] == vdPrimary && pri == nil {
			pri = d
		}
		if d[0] == vdSupplementary && d[88] == '%' && d[89] == '/' {
			// Linux stops at the first Joliet descriptor.
			switch d[90] {
			case '@':
				f.joliet = 1
			case 'C':
				f.joliet = 2
			case 'E':
				f.joliet = 3
			}
			joliet = d
			break
		}
	}
	desc := pri
	if desc == nil && f.joliet > 0 {
		desc = joliet
	}
	if desc == nil {
		return nil, errNotISO9660("no primary volume descriptor")
	}
	f.zones = int64(le32(desc[80:]))
	switch bs := le16(desc[128:]); bs {
	case 1024, 2048:
		// Linux mounts with blocks of at least 1024 bytes, and refuses
		// smaller logical blocks.
		f.bs = int64(bs)
		f.bits = 10
		if bs == 2048 {
			f.bits = 11
		}
	default:
		return nil, errNotISO9660("logical block size of %d bytes", bs)
	}
	f.cache.init()
	rootBlock := rootExtent(desc)
	root, rootErr := f.inode(rootBlock, 0, false)
	jolietBlock := int64(-1)
	if f.joliet > 0 {
		jolietBlock = rootExtent(joliet)
	}
	if rootErr != nil {
		if jolietBlock < 0 || jolietBlock == rootBlock || !unreadable(rootErr) {
			return nil, rootErr
		}
		// A damaged primary root, of a good Joliet one.
		f.rock = 0
	}
	if f.rock == 1 && f.joliet > 0 {
		empty, err := f.rootEmpty(rootBlock)
		if err != nil {
			return nil, err
		}
		if empty {
			// A Rock Ridge root of no entries, of a Joliet one that
			// has them, as Linux takes it.
			f.rock = 0
		}
	}
	f.label = strings.TrimRight(string(desc[40:72]), " ")
	switch {
	case f.rock == 1:
		f.joliet = 0
	case f.joliet > 0:
		f.rock = 0
		f.label = strings.TrimRight(ucs2(joliet[40:72]), " ")
		if jolietBlock != rootBlock {
			root, rootErr = f.inode(jolietBlock, 0, false)
			if rootErr != nil {
				return nil, rootErr
			}
		}
	}
	if !root.isDir() {
		return nil, errCorrupt("root directory is not a directory")
	}
	f.root = root
	f.opened = true
	return f, nil
}

// rootExtent returns the block of the root directory of the volume
// descriptor d.
func rootExtent(d []byte) int64 {
	rec := d[156:]
	return int64(le32(rec[2:])) + int64(rec[1])
}

// rootEmpty reports whether the first block of the directory at block has
// fewer than three records, as of the root of an image whose names are in
// its Joliet tree alone. A block that can't be read is taken as empty
// where the image is damaged or cut short, and otherwise returns the error.
func (f *FS) rootEmpty(block int64) (bool, error) {
	b, err := f.block(block)
	if err != nil {
		if unreadable(err) {
			return true, nil
		}
		return false, err
	}
	off, n := 0, 0
	for n < 3 && off < len(b) && b[off] != 0 {
		n++
		off += int(b[off])
	}
	return n < 3, nil
}

// RockRidge reports whether the names and attributes are Rock Ridge's,
// as the root directory announces them, or has their SP entry. Linux
// reads Rock Ridge entries of an image of neither too, where it has no
// Joliet names, and so does FS.
func (f *FS) RockRidge() bool { return f.rock == 1 || f.rock == 2 && f.rockSkip >= 0 }

// JolietLevel returns the level of the Joliet names used, of 1 to 3, or 0
// where they aren't.
func (f *FS) JolietLevel() int { return f.joliet }

// BlockSize returns the logical block size, of 1024 or 2048 bytes.
func (f *FS) BlockSize() int64 { return f.bs }

// Label returns the volume identifier of the volume descriptor of the
// names used, without the spaces it is padded with.
func (f *FS) Label() string { return f.label }

// ucs2 returns the UCS-2 text b, big-endian, as Joliet records it.
// It ends at a zero unit, as of text padded with zeros.
func ucs2(b []byte) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		c := binary.BigEndian.Uint16(b[i:])
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func le16(b []byte) uint16 { return binary.LittleEndian.Uint16(b) }
func le32(b []byte) uint32 { return binary.LittleEndian.Uint32(b) }

// readAt reads all of b at off, and returns how many bytes it read. A
// read short of the end of the image returns io.ErrUnexpectedEOF.
func readAt(r io.ReaderAt, b []byte, off int64) (int, error) {
	n, err := r.ReadAt(b, off)
	if n == len(b) {
		return n, nil
	}
	if err == nil || err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// block returns logical block n. One beyond the end of the image returns
// io.ErrUnexpectedEOF.
func (f *FS) block(n int64) ([]byte, error) {
	if n < 0 || n > (1<<62)>>f.bits {
		return nil, io.ErrUnexpectedEOF
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if b := f.cache.get(n); b != nil {
		return b, nil
	}
	b := make([]byte, f.bs)
	if _, err := readAt(f.r, b, n<<f.bits); err != nil {
		return nil, err
	}
	f.cache.put(n, b)
	return b, nil
}

// blockCache keeps the blocks read last, as a directory's block is read
// for each of its entries.
type blockCache struct {
	n    []int64
	b    [][]byte
	next int
}

const cachedBlocks = 32

func (c *blockCache) init() {
	c.n = make([]int64, cachedBlocks)
	c.b = make([][]byte, cachedBlocks)
}

func (c *blockCache) get(n int64) []byte {
	for i, m := range c.n {
		if m == n && c.b[i] != nil {
			return c.b[i]
		}
	}
	return nil
}

func (c *blockCache) put(n int64, b []byte) {
	c.n[c.next], c.b[c.next] = n, b
	c.next = (c.next + 1) % len(c.n)
}
