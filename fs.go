// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package iso9660

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

var (
	// ErrCompressed is returned by DirEntry.Extents for a file compressed
	// with zisofs, which can't be read in place.
	ErrCompressed = errors.New("compressed with zisofs, not stored as it reads")
	// ErrNotRegular is returned by DirEntry.Extents for what isn't a
	// regular file.
	ErrNotRegular = errors.New("not a regular file")
	// ErrLoop is returned for a path through too many symlinks.
	ErrLoop = errors.New("too many levels of symlinks")
)

// Stat is an entry, as the Sys of the fs.FileInfo of an entry gives it,
// with what Linux shows of it. Without Rock Ridge, an entry has a mode of
// 0555, and owners and links of 0 and 1.
type Stat struct {
	// Mode is the entry's mode, and UnixMode the same of Linux's bits.
	Mode     fs.FileMode
	UnixMode uint32
	Nlink    uint32
	UID, GID uint32
	// Major and Minor are a device's numbers.
	Major, Minor uint32
	// Size is a file's size, decompressed, a directory's that of its
	// records' blocks and a symlink's that of its target.
	Size int64
	// Ino is the inode number Linux gives the entry, of where its record
	// is, and of a directory, of where its own records start, which tells
	// a directory at two paths.
	Ino uint64
	// Mtime, Atime and Ctime are as Linux gives them, the time of the
	// entry's record where Rock Ridge records none, to the second, or to
	// the hundredth of one of Rock Ridge's long form. Btime is the
	// creation time Rock Ridge records, or zero, which Linux gives as
	// Ctime where no attribute change time follows it.
	Mtime, Atime, Ctime, Btime time.Time
	// Hidden is of an entry its record hides, which Linux lists.
	Hidden bool
	// Compressed is of a file compressed with zisofs.
	Compressed bool
	// Interleaved is of a file recorded in interleaved units, which isn't
	// read, and which Linux reads as empty.
	Interleaved bool
}

func newStat(n *inode, bits uint) *Stat {
	st := &Stat{
		UnixMode: uint32(n.mode), Nlink: n.nlink, UID: n.uid, GID: n.gid,
		Major: n.major, Minor: n.minor, Size: n.size, Ino: n.ino(bits),
		Mtime: n.mtime, Atime: n.atime, Ctime: n.ctime, Btime: n.btime,
		Hidden: n.hidden, Compressed: n.zisofs, Interleaved: n.interleaved,
	}
	st.Mode = fileMode(n.mode)
	return st
}

// fileMode returns the fs.FileMode of the Unix mode m.
func fileMode(m uint16) fs.FileMode {
	mode := fs.FileMode(m & 0o777)
	if m&0o4000 != 0 {
		mode |= fs.ModeSetuid
	}
	if m&0o2000 != 0 {
		mode |= fs.ModeSetgid
	}
	if m&0o1000 != 0 {
		mode |= fs.ModeSticky
	}
	switch m & sIFMT {
	case sIFDIR:
		mode |= fs.ModeDir
	case sIFLNK:
		mode |= fs.ModeSymlink
	case sIFCHR:
		mode |= fs.ModeDevice | fs.ModeCharDevice
	case sIFBLK:
		mode |= fs.ModeDevice
	case sIFIFO:
		mode |= fs.ModeNamedPipe
	case sIFSOCK:
		mode |= fs.ModeSocket
	}
	return mode
}

// dirent is an entry of a directory, as listed, of its inode or, where
// that can't be read, the error and whether its record is a directory's.
type dirent struct {
	name  string
	n     *inode
	err   error
	isDir bool
}

// node is an entry found, with the first blocks of the directories it is
// in, to tell a directory in itself.
type node struct {
	n         *inode
	ancestors []int64
}

// child returns the node of d, an entry of n's directory.
func (nd *node) child(d *dirent) *node {
	return &node{n: d.n, ancestors: append(slices.Clip(nd.ancestors), nd.n.first.start)}
}

// dirScan walks the records of a directory, as Linux lists them: a file
// of sections once, of the name of its last, and neither entries whose
// names Rock Ridge hides nor associated files. Entries whose names aren't
// valid in a path, as of a slash, are left out too. A damaged record ends
// the walk, with ErrCorrupt, and so does the end of the image, with
// io.ErrUnexpectedEOF, where Linux ends it without an error.
//
// Where lookup is set, it walks them as Linux looks names up instead,
// each record of a file of sections by its own name and of the inode of
// its own record.
type dirScan struct {
	f      *FS
	n      *inode
	lookup bool
	// b is the block block, the blk-th of the directory, of the record
	// at off, which is pos bytes into the directory.
	b          []byte
	blk, block int64
	off        int
	pos        int64
	// inoBlock and inoOff are of the record of the inode of the entry
	// being read, of its first section, or of a directory, its own first
	// record, as Linux takes it. firstDE is of a record that starts an
	// entry.
	inoBlock int64
	inoOff   int
	firstDE  bool
	done     bool
}

// scanned is an entry a dirScan lists, of its name and where the record
// of its inode is.
type scanned struct {
	name  string
	isDir bool
	block int64
	off   int
}

func (f *FS) scan(n *inode) *dirScan {
	return &dirScan{f: f, n: n, firstDE: true}
}

// next returns the next entry listed, or false at the end of the
// directory or after an error.
func (s *dirScan) next() (scanned, bool, error) {
	f := s.f
	for !s.done && s.pos < s.n.size {
		if s.b == nil {
			block, _, err := f.mapRun(s.n, s.blk)
			if err != nil {
				s.done = true
				return scanned{}, false, err
			}
			s.block = block
			b, err := f.block(s.block)
			if err != nil {
				s.done = true
				return scanned{}, false, err
			}
			s.b = b
		}
		if s.off >= len(s.b) || s.b[s.off] == 0 {
			s.b = nil
			s.blk++
			s.pos, s.off = s.blk<<f.bits, 0
			continue
		}
		rec, err := dirRecord(s.b, s.off)
		if err != nil {
			s.done = true
			return scanned{}, false, errCorrupt("%v in block %d", err, s.block)
		}
		recOff := s.off
		s.off += len(rec)
		s.pos += int64(len(rec))
		flags := rec[recFlags]
		if s.firstDE || s.lookup {
			s.inoBlock, s.inoOff = s.block, recOff
			if flags&flagDir != 0 {
				s.inoBlock = int64(le32(rec[recExtent:])) + int64(rec[recXattrLen])
				s.inoOff = 0
			}
		}
		if flags&flagMultiple != 0 && !s.lookup {
			s.firstDE = false
			continue
		}
		s.firstDE = true
		nameLen := rec[recNameLen]
		if nameLen == 1 && (rec[recName] == 0 || rec[recName] == 1) {
			continue
		}
		if flags&flagAssociated != 0 {
			continue
		}
		name, ok, err := f.name(rec)
		if err != nil {
			s.done = true
			return scanned{}, false, err
		}
		if !ok {
			continue
		}
		return scanned{name: name, isDir: flags&flagDir != 0, block: s.inoBlock, off: s.inoOff}, true, nil
	}
	return scanned{}, false, nil
}

// dirent returns the entry e of the directory nd, of its inode, or of
// the error of its damage. Another error of reading it is returned.
func (f *FS) dirent(nd *node, e scanned) (dirent, error) {
	d := dirent{name: e.name, isDir: e.isDir}
	d.n, d.err = f.inode(e.block, e.off, false)
	if d.err != nil && !unreadable(d.err) {
		return d, d.err
	}
	if d.err == nil && d.n.isDir() {
		start := d.n.first.start
		if start == nd.n.first.start || slices.Contains(nd.ancestors, start) {
			d.err = errCorrupt("directory at block %d is in itself", start)
		}
	}
	return d, nil
}

// readDir returns the entries of the directory nd (see dirScan), those
// before an error with it.
func (f *FS) readDir(nd *node) ([]dirent, error) {
	var out []dirent
	s := f.scan(nd.n)
	for {
		e, ok, err := s.next()
		if !ok {
			return out, err
		}
		d, err := f.dirent(nd, e)
		if err != nil {
			return out, err
		}
		out = append(out, d)
	}
}

// find returns the first entry of the directory nd of the name elem, as
// Linux looks it up, reading the inode of that entry alone. A name not
// before damage to the directory, or the end of the image, doesn't
// exist, as on Linux.
func (f *FS) find(nd *node, elem string) (*dirent, error) {
	l := f.listing(nd.n)
	e, ok := l.first[f.fold(elem)]
	if !ok {
		if l.err != nil && !unreadable(l.err) {
			return nil, l.err
		}
		return nil, fs.ErrNotExist
	}
	d, err := f.dirent(nd, e)
	if err != nil {
		return nil, err
	}
	return &d, nil
}

// listing is the entries of a directory, as find looks them up, the
// first record of each name, as fold keys it, and the error that ended
// them.
type listing struct {
	first map[string]scanned
	err   error
}

// listingCache keeps the listings of the directories looked up last, the
// last first, as each path is looked up from the root, through the same
// directories, where Linux keeps the entries it looked up.
type listingCache []cachedListing

type cachedListing struct {
	key listingKey
	l   *listing
}

const cachedListings = 8

// listingKey is of a directory of one section, where its records are.
type listingKey struct {
	start, size int64
}

// get returns the listing of key, if kept, and makes it the last used.
func (c listingCache) get(key listingKey) *listing {
	for i, e := range c {
		if e.key == key {
			copy(c[1:i+1], c[:i])
			c[0] = e
			return e.l
		}
	}
	return nil
}

// put keeps l as the listing of key, the last used.
func (c *listingCache) put(key listingKey, l *listing) {
	if len(*c) < cachedListings {
		*c = append(*c, cachedListing{})
	}
	copy((*c)[1:], *c)
	(*c)[0] = cachedListing{key: key, l: l}
}

// listing returns the listing of the directory n, from the cache where it
// is there. A listing ended by damage or by the end of the image is kept
// too, and one ended by another error of reading it is not, for the next
// lookup to read it again.
func (f *FS) listing(n *inode) *listing {
	key := listingKey{start: n.first.start, size: n.size}
	cache := n.first.nextBlock == 0
	if cache {
		f.listMu.Lock()
		l := f.listings.get(key)
		f.listMu.Unlock()
		if l != nil {
			return l
		}
	}
	l := &listing{first: map[string]scanned{}}
	s := f.scan(n)
	s.lookup = true
	for {
		e, ok, err := s.next()
		if !ok {
			l.err = err
			break
		}
		k := f.fold(e.name)
		if _, dup := l.first[k]; !dup {
			l.first[k] = e
		}
	}
	if cache && (l.err == nil || unreadable(l.err)) {
		f.listMu.Lock()
		f.listings.put(key, l)
		f.listMu.Unlock()
	}
	return l
}

// unreadable reports whether err is of damage to the file system, or of
// its image cut short, rather than of reading it.
func unreadable(err error) bool {
	return errors.Is(err, ErrCorrupt) || errors.Is(err, io.ErrUnexpectedEOF)
}

// name returns the name Linux lists the record rec by, its Rock Ridge
// name, its Joliet one or its own, lowercased and without its version,
// and whether it is listed, or an error where its Rock Ridge name can't
// be read, other than of damage.
func (f *FS) name(rec []byte) (string, bool, error) {
	if f.rock != 0 {
		name, ok, hide, err := f.rockName(rec)
		if err != nil || hide {
			return "", false, err
		}
		if ok {
			return name, validName(name), nil
		}
	}
	raw := rec[recName : recName+int(rec[recNameLen])]
	var name string
	if f.joliet > 0 {
		name = jolietName(raw)
	} else {
		name = isoName(raw)
	}
	return name, validName(name), nil
}

// validName reports whether name is valid as an element of a path.
func validName(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.Contains(name, "/")
}

// isoName returns the name raw as Linux maps it by default: lowercased,
// without a version of 1, and with other semicolons as dots.
func isoName(raw []byte) string {
	b := make([]byte, 0, len(raw))
	n := len(raw)
	for i := 0; i < n; i++ {
		c := raw[i]
		if c == 0 {
			break
		}
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		}
		if c == '.' && i == n-3 && raw[i+1] == ';' && raw[i+2] == '1' {
			break
		}
		if c == ';' && i == n-2 && raw[i+1] == '1' {
			break
		}
		if c == ';' || c == '/' {
			c = '.'
		}
		b = append(b, c)
	}
	return string(b)
}

// jolietName returns the Joliet name raw as Linux converts it: to UTF-8,
// up to a zero and without unpaired surrogates, its version of 1 and dots
// at its end.
func jolietName(raw []byte) string {
	var b []byte
	units := len(raw) / 2
	for i := 0; i < units; i++ {
		u := rune(raw[2*i])<<8 | rune(raw[2*i+1])
		if u == 0 {
			break
		}
		if u >= 0xd800 && u <= 0xdfff {
			if u >= 0xdc00 || i+1 >= units {
				continue
			}
			v := rune(raw[2*i+2])<<8 | rune(raw[2*i+3])
			if v < 0xdc00 || v > 0xdfff {
				continue
			}
			u = 0x10000 + (u-0xd800)<<10 + (v - 0xdc00)
			i++
		}
		b = utf8.AppendRune(b, u)
	}
	if len(b) > 2 && b[len(b)-2] == ';' && b[len(b)-1] == '1' {
		b = b[:len(b)-2]
	}
	for len(b) >= 2 && b[len(b)-1] == '.' {
		b = b[:len(b)-1]
	}
	return string(b)
}

// fold returns the key of name that a name of a path matches it by, as
// Linux compares them, a Joliet name regardless of case, as Linux's
// tolower takes it of Latin-1, and of dots at the end.
func (f *FS) fold(name string) string {
	if f.joliet == 0 {
		return name
	}
	b := []byte(strings.TrimRight(name, "."))
	for i, c := range b {
		b[i] = latin1Lower(c)
	}
	return string(b)
}

func latin1Lower(c byte) byte {
	if c >= 'A' && c <= 'Z' || c >= 0xc0 && c <= 0xde && c != 0xd7 {
		return c + 0x20
	}
	return c
}

// maxLinks is how many symlinks a path is followed through, as Linux's
// 40.
const maxLinks = 40

// lookup returns the node at name, a path valid for fs.FS, following
// symlinks on its way and, with follow, at its end. A symlink's absolute
// target is from the root of the image.
func (f *FS) lookup(op, name string, follow bool) (*node, error) {
	fail := func(err error) (*node, error) {
		return nil, &fs.PathError{Op: op, Path: name, Err: err}
	}
	if !fs.ValidPath(name) {
		return fail(fs.ErrInvalid)
	}
	root := &node{n: f.root}
	// dirs are the directories walked, from the root.
	dirs := []*node{root}
	rest := strings.Split(name, "/")
	links := 0
	for len(rest) > 0 {
		elem := rest[0]
		rest = rest[1:]
		cur := dirs[len(dirs)-1]
		if !cur.n.isDir() {
			return fail(errNotDir)
		}
		switch elem {
		case ".", "":
			continue
		case "..":
			if len(dirs) > 1 {
				dirs = dirs[:len(dirs)-1]
			}
			continue
		}
		d, err := f.find(cur, elem)
		if err != nil {
			return fail(err)
		}
		if d.err != nil {
			return fail(d.err)
		}
		next := cur.child(d)
		if d.n.mode&sIFMT == sIFLNK && (follow || len(rest) > 0) {
			if links++; links > maxLinks {
				return fail(ErrLoop)
			}
			target, err := f.rockLink(d.n)
			if err != nil {
				return fail(err)
			}
			if strings.HasPrefix(target, "/") {
				dirs = dirs[:1]
			}
			rest = append(strings.Split(target, "/"), rest...)
			continue
		}
		dirs = append(dirs, next)
	}
	return dirs[len(dirs)-1], nil
}

// errNotDir is of a path through what isn't a directory.
var errNotDir = errors.New("not a directory")

// Open opens the file or directory name, a path of slashes as fs.FS takes
// it, following symlinks, matching each element with an entry's name as
// Linux does, the first in the directory that matches. A file is an
// io.ReaderAt and io.Seeker too, and a directory an fs.ReadDirFile. A
// name that isn't valid UTF-8, as a Rock Ridge name may be, is in no
// valid path, and its entry is opened with DirEntry.Open.
func (f *FS) Open(name string) (fs.File, error) {
	nd, err := f.lookup("open", name, true)
	if err != nil {
		return nil, err
	}
	return f.open(nd, path.Base(name))
}

// Stat returns the fs.FileInfo of the entry name, following symlinks (see
// Open).
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	nd, err := f.lookup("stat", name, true)
	if err != nil {
		return nil, err
	}
	return f.info(nd.n, path.Base(name)), nil
}

// Lstat returns the fs.FileInfo of the entry name, not following a
// symlink there (see Open).
func (f *FS) Lstat(name string) (fs.FileInfo, error) {
	nd, err := f.lookup("lstat", name, false)
	if err != nil {
		return nil, err
	}
	return f.info(nd.n, path.Base(name)), nil
}

// ReadLink returns the target of the symlink name (see Open).
func (f *FS) ReadLink(name string) (string, error) {
	nd, err := f.lookup("readlink", name, false)
	if err != nil {
		return "", err
	}
	if nd.n.mode&sIFMT != sIFLNK {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: fs.ErrInvalid}
	}
	target, err := f.rockLink(nd.n)
	if err != nil {
		return "", &fs.PathError{Op: "readlink", Path: name, Err: err}
	}
	return target, nil
}

// ReadDir returns the entries of the directory name, sorted by name (see
// Open). Where a damaged record ends the directory, it returns those
// before it, and the error.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	nd, err := f.lookup("readdir", name, true)
	if err != nil {
		return nil, err
	}
	if !nd.n.isDir() {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: errNotDir}
	}
	entries, err := f.dirEntries(nd)
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	if err != nil {
		return entries, &fs.PathError{Op: "readdir", Path: name, Err: err}
	}
	return entries, nil
}

// dirEntries returns the entries of the directory nd, in its order.
func (f *FS) dirEntries(nd *node) ([]fs.DirEntry, error) {
	list, err := f.readDir(nd)
	entries := make([]fs.DirEntry, len(list))
	for i := range list {
		entries[i] = &DirEntry{f: f, parent: nd, d: list[i]}
	}
	return entries, err
}

func (f *FS) info(n *inode, name string) *fileInfo {
	return &fileInfo{name: name, st: newStat(n, f.bits)}
}

// open returns the open file of nd, of the name name.
func (f *FS) open(nd *node, name string) (fs.File, error) {
	fl := &file{f: f, nd: nd, name: name}
	if nd.n.zisofs && nd.n.mode&sIFMT == sIFREG {
		fl.z = newZisofs(f, nd.n)
	}
	return fl, nil
}

type fileInfo struct {
	name string
	st   *Stat
}

func (fi *fileInfo) Name() string       { return fi.name }
func (fi *fileInfo) Size() int64        { return fi.st.Size }
func (fi *fileInfo) Mode() fs.FileMode  { return fi.st.Mode }
func (fi *fileInfo) ModTime() time.Time { return fi.st.Mtime }
func (fi *fileInfo) IsDir() bool        { return fi.st.Mode.IsDir() }
func (fi *fileInfo) Sys() any           { return fi.st }

// DirEntry is an entry of a directory, as its ReadDir lists it.
type DirEntry struct {
	f      *FS
	parent *node
	d      dirent
}

func (d *DirEntry) Name() string { return d.d.name }

func (d *DirEntry) IsDir() bool { return d.Type().IsDir() }

// Type returns the type of the entry, of its record where it can't be
// read.
func (d *DirEntry) Type() fs.FileMode {
	if d.d.err != nil {
		if d.d.isDir {
			return fs.ModeDir
		}
		return 0
	}
	return fileMode(d.d.n.mode).Type()
}

// Info returns the fs.FileInfo of the entry, or an error where it can't
// be read, as Linux fails to stat it.
func (d *DirEntry) Info() (fs.FileInfo, error) {
	if d.d.err != nil {
		return nil, &fs.PathError{Op: "stat", Path: d.Name(), Err: d.d.err}
	}
	return d.f.info(d.d.n, d.Name()), nil
}

// Open opens the entry itself, not following a symlink, which reads as
// its target, rather than the first entry of its name.
func (d *DirEntry) Open() (fs.File, error) {
	if d.d.err != nil {
		return nil, &fs.PathError{Op: "open", Path: d.Name(), Err: d.d.err}
	}
	return d.f.open(d.parent.child(&d.d), d.Name())
}

func (d *DirEntry) String() string { return fs.FormatDirEntry(d) }

// Extents returns where the data of a regular file is in the image, in
// its order, those in a row merged. A file compressed with zisofs returns
// ErrCompressed, and an interleaved one, as Linux reads it, none.
func (d *DirEntry) Extents() ([]Extent, error) {
	if d.d.err != nil {
		return nil, &fs.PathError{Op: "extents", Path: d.Name(), Err: d.d.err}
	}
	n := d.d.n
	switch {
	case n.mode&sIFMT != sIFREG:
		return nil, &fs.PathError{Op: "extents", Path: d.Name(), Err: ErrNotRegular}
	case n.zisofs:
		return nil, &fs.PathError{Op: "extents", Path: d.Name(), Err: ErrCompressed}
	}
	x, err := d.f.extents(n, n.size)
	if err != nil {
		return nil, &fs.PathError{Op: "extents", Path: d.Name(), Err: err}
	}
	return x, nil
}

// file is an open file or directory.
type file struct {
	f    *FS
	nd   *node
	name string
	off  int64
	z    *zisofs
	// scan is of a directory's entries left for ReadDir, once started.
	scan   *dirScan
	closed bool
}

var errClosed = errors.New("file already closed")

func (fl *file) Stat() (fs.FileInfo, error) {
	if fl.closed {
		return nil, errClosed
	}
	return fl.f.info(fl.nd.n, fl.name), nil
}

func (fl *file) Read(b []byte) (int, error) {
	n, err := fl.ReadAt(b, fl.off)
	fl.off += int64(n)
	if err == io.EOF && n > 0 {
		err = nil
	}
	return n, err
}

// ReadAt reads the data of a regular file at off, or of a symlink, its
// target. A device, a FIFO or a socket reads as empty. A read beyond the
// end of the image returns the bytes before it and io.ErrUnexpectedEOF.
func (fl *file) ReadAt(b []byte, off int64) (int, error) {
	if fl.closed {
		return 0, errClosed
	}
	n := fl.nd.n
	if off < 0 {
		return 0, &fs.PathError{Op: "read", Path: fl.name, Err: fs.ErrInvalid}
	}
	switch n.mode & sIFMT {
	case sIFREG:
	case sIFLNK:
		target, err := fl.f.rockLink(n)
		if err != nil {
			return 0, &fs.PathError{Op: "read", Path: fl.name, Err: err}
		}
		if off >= int64(len(target)) {
			return 0, io.EOF
		}
		k := copy(b, target[off:])
		if k < len(b) {
			return k, io.EOF
		}
		return k, nil
	case sIFDIR:
		return 0, &fs.PathError{Op: "read", Path: fl.name, Err: errIsDir}
	default:
		// A device, a FIFO or a socket, of no data.
		return 0, io.EOF
	}
	if off >= n.size {
		return 0, io.EOF
	}
	want := b
	if rest := n.size - off; int64(len(want)) > rest {
		want = want[:rest]
	}
	var k int
	var err error
	if fl.z != nil {
		k, err = fl.z.readAt(want, off)
	} else {
		k, err = fl.f.dataAt(n, want, off)
	}
	if err != nil {
		return k, &fs.PathError{Op: "read", Path: fl.name, Err: err}
	}
	if k < len(b) {
		return k, io.EOF
	}
	return k, nil
}

var errIsDir = errors.New("is a directory")

func (fl *file) Seek(offset int64, whence int) (int64, error) {
	if fl.closed {
		return 0, errClosed
	}
	switch whence {
	case io.SeekStart:
	case io.SeekCurrent:
		offset += fl.off
	case io.SeekEnd:
		offset += fl.nd.n.size
	default:
		return 0, &fs.PathError{Op: "seek", Path: fl.name, Err: fs.ErrInvalid}
	}
	if offset < 0 {
		return 0, &fs.PathError{Op: "seek", Path: fl.name, Err: fs.ErrInvalid}
	}
	fl.off = offset
	return offset, nil
}

// ReadDir returns the directory's next n entries, in its order, or all
// that are left where n <= 0.
func (fl *file) ReadDir(count int) ([]fs.DirEntry, error) {
	if fl.closed {
		return nil, errClosed
	}
	if !fl.nd.n.isDir() {
		return nil, &fs.PathError{Op: "readdir", Path: fl.name, Err: errNotDir}
	}
	if fl.scan == nil {
		fl.scan = fl.f.scan(fl.nd.n)
	}
	var out []fs.DirEntry
	for count <= 0 || len(out) < count {
		e, ok, err := fl.scan.next()
		if !ok && err == nil {
			break
		}
		var d dirent
		if err == nil {
			d, err = fl.f.dirent(fl.nd, e)
		}
		if err != nil {
			// The entries before the error that ended the listing,
			// and the error, once.
			fl.scan.done = true
			return out, &fs.PathError{Op: "readdir", Path: fl.name, Err: err}
		}
		out = append(out, &DirEntry{f: fl.f, parent: fl.nd, d: d})
	}
	if count > 0 && len(out) == 0 {
		return nil, io.EOF
	}
	return out, nil
}

func (fl *file) Close() error {
	if fl.closed {
		return errClosed
	}
	fl.closed = true
	return nil
}

var (
	_ fs.ReadDirFS   = (*FS)(nil)
	_ fs.StatFS      = (*FS)(nil)
	_ fs.ReadLinkFS  = (*FS)(nil)
	_ fs.ReadDirFile = (*file)(nil)
	_ io.ReaderAt    = (*file)(nil)
	_ io.Seeker      = (*file)(nil)
)
