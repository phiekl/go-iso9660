// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import (
	"bytes"
	"compress/zlib"
	"errors"
	"io"
	"sort"
	"sync"
)

// zisofs reads a file compressed with zisofs: a header, a table of where
// each block's zlib stream starts and the last ends, and the streams, of
// blocks of 1<<shift bytes once decompressed, a block of no stream of
// zeros.
type zisofs struct {
	f *FS
	n *inode

	mu sync.Mutex
	// k is the block in buf, or -1, of which the bytes up to good read,
	// and those after fail with err.
	k    int64
	buf  []byte
	good int64
	err  error
}

func newZisofs(f *FS, n *inode) *zisofs {
	return &zisofs{f: f, n: n, k: -1}
}

// deflateBound is the most a block of s bytes is compressed to, as
// Linux's, which refuses a stream longer.
func deflateBound(s int64) int64 {
	return s + (s+7)>>3 + (s+63)>>6 + 11
}

// readAt reads all of b at off, of the file's decompressed data.
func (z *zisofs) readAt(b []byte, off int64) (int, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	shift := z.n.zShift
	done := 0
	for len(b) > 0 {
		k := off >> shift
		if k != z.k {
			z.load(k)
		}
		in := off - k<<shift
		if in >= z.good {
			// The block is read again next time, as Linux reads a
			// page again that failed.
			err := z.err
			z.k = -1
			return done, err
		}
		c := copy(b, z.buf[in:z.good])
		b = b[c:]
		off += int64(c)
		done += c
	}
	return done, nil
}

// load decompresses block k into buf, as Linux's zisofs_uncompress_block
// does. A stream shorter than its block leaves zeros after it. Where a
// stream fails, the pages decompressed before the page it fails in read,
// as Linux marks each page read as it fills it.
func (z *zisofs) load(k int64) {
	size := int64(1) << z.n.zShift
	if z.buf == nil {
		z.buf = make([]byte, size)
	}
	clear(z.buf)
	z.k, z.good, z.err = k, 0, nil
	var ptr [8]byte
	if _, err := z.f.dataAt(z.n, ptr[:], (int64(z.n.zHeader)+k)*4); err != nil {
		z.err = err
		return
	}
	start, end := int64(le32(ptr[:])), int64(le32(ptr[4:]))
	if start > end || end-start > deflateBound(size) {
		z.err = errCorrupt("zisofs block %d from %d to %d", k, start, end)
		return
	}
	if start == end {
		z.good = size
		return
	}
	in := make([]byte, end-start)
	got, rerr := z.f.dataAt(z.n, in, start)
	if rerr != nil {
		// A block of the image that fails to read fails whole.
		in = in[:max(0, (start+int64(got))&^(z.f.bs-1)-start)]
	}
	// Linux decompresses into the block's pages, up to the end of the
	// page the file's size ends in. A stream longer than the pages it
	// reads no further.
	room := min(size, (z.n.size+pageSize-1)&^(pageSize-1)-k*size)
	out := z.buf[:room]
	n, err := inflate(in, out)
	if err == io.EOF || err == errMore {
		z.good = size
		return
	}
	// Where the stream doesn't end right, it is read as Linux reads it,
	// a block of the image at a time, until the stream ends or fails, or
	// a page it fills ends the block's pages. A block smaller than a page
	// that doesn't end it leaves the page room. Where reading up to a
	// block stops, reading further stops there too, and the block it
	// stops in is searched for.
	full := (k*size+room)%pageSize == 0
	stops := func(n int, err error) bool {
		return !errors.Is(err, io.ErrUnexpectedEOF) || full && n == len(out)
	}
	if stops(n, err) {
		bs := z.f.bs
		first := bs - start&(bs-1)
		upTo := func(i int) []byte { return in[:min(first+int64(i)*bs, int64(len(in)))] }
		blocks := 1 + int(max(0, int64(len(in))-first+bs-1)/bs)
		if i := sort.Search(blocks-1, func(i int) bool { return stops(inflate(upTo(i), out)) }); i < blocks-1 {
			n, err = inflate(upTo(i), out)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			// The page the stream fails in fails, as does a page it
			// fills in the same block of the image.
			z.good = max(int64(n)-1, 0) &^ (pageSize - 1)
			z.err = errCorrupt("zisofs block %d: %v", k, err)
			return
		}
		z.good = size
		return
	}
	if rerr != nil {
		// The page the stream was read into when the block failed
		// fails.
		z.good, z.err = int64(n)&^(pageSize-1), rerr
		return
	}
	// Where the stream is cut short by the end recorded for it, Linux
	// leaves the rest of the page as zeros, and reads the pages after it
	// as zeros here too.
	z.good = size
}

// errMore is of a stream with more data than is read of it.
var errMore = errors.New("more data")

// inflate decompresses the zlib stream in into out, and returns how much
// of out it filled, and io.EOF where the stream ends there, its checksum
// right, errMore where it goes on, io.ErrUnexpectedEOF where in ends
// before it, or what is wrong with it.
func inflate(in, out []byte) (int, error) {
	zr, err := zlib.NewReader(bytes.NewReader(in))
	if err == io.EOF {
		return 0, io.ErrUnexpectedEOF
	}
	if err != nil {
		return 0, err
	}
	n := 0
	for n < len(out) {
		k, err := zr.Read(out[n:])
		n += k
		if err != nil {
			return n, err
		}
	}
	var one [1]byte
	for {
		k, err := zr.Read(one[:])
		if k > 0 {
			return n, errMore
		}
		if err != nil {
			return n, err
		}
	}
}
