// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Command compare compares what isokit.py recorded of Linux's isofs with
// what go-iso9660 reads of the same images and damaged copies of them.
//
//	compare IMAGES RESULTS [NAME...]
//
// It prints each difference, up to 8 of each image, then the number of
// images and copies of each kind of difference, with an example, and the
// number of entries of each kind of difference or agreement. Names given
// after the directories compare only those. It compares only what
// RESULTS/info.json says a run that finished recorded, of the images and
// variants.json as they were.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"pxy.se/go/iso9660"
)

// readCap is how much of a file isokit.py hashes from its start, and
// tailCap the most of its end.
const (
	readCap = 64 << 20
	tailCap = 1 << 20
)

type result struct {
	Image      string  `json:"image"`
	MountError *string `json:"mount_error"`
	// MountStatus is mount's exit status, 124 where timeout gave up.
	MountStatus int      `json:"mount_status"`
	DumpError   *string  `json:"dump_error"`
	Entries     []entry  `json:"entries"`
	Truncated   bool     `json:"truncated"`
	KernelLog   []string `json:"kernel_log"`
}

type entry struct {
	Path       string   `json:"path"`
	StatError  string   `json:"stat_error"`
	Statx      *statx   `json:"statx"`
	Children   []string `json:"children"`
	ListError  string   `json:"list_error"`
	ListLimit  bool     `json:"list_limit"`
	DepthLimit bool     `json:"depth_limit"`
	Read       *read    `json:"read"`
	// Link is a symlink's target, in hex.
	Link      *string `json:"link"`
	LinkError string  `json:"link_error"`
	// Lookups are what other spellings of the entry's name, in hex, give
	// looked up in its directory.
	Lookups map[string]lookup `json:"lookups"`
}

type statx struct {
	Mode      uint32 `json:"mode"`
	Size      int64  `json:"size"`
	Nlink     uint32 `json:"nlink"`
	UID       uint32 `json:"uid"`
	GID       uint32 `json:"gid"`
	Ino       uint64 `json:"ino"`
	RdevMajor uint32 `json:"rdev_major"`
	RdevMinor uint32 `json:"rdev_minor"`
	// Times are in nanoseconds, which a damaged date can take past
	// int64.
	Mtime json.Number `json:"mtime_ns"`
	Atime json.Number `json:"atime_ns"`
	Ctime json.Number `json:"ctime_ns"`
}

type read struct {
	OpenError string `json:"open_error"`
	Error     string `json:"error"`
	Bytes     int64  `json:"bytes"`
	Sha256    string `json:"sha256"`
	Capped    bool   `json:"capped"`
	// Tail is of the end of a file longer than readCap.
	Tail *tail `json:"tail"`
}

type tail struct {
	Offset int64  `json:"offset"`
	Error  string `json:"error"`
	Bytes  int64  `json:"bytes"`
	Sha256 string `json:"sha256"`
}

type lookup struct {
	Error string  `json:"error"`
	Ino   *uint64 `json:"ino"`
}

type variant struct {
	Name   string               `json:"name"`
	Base   string               `json:"base"`
	Writes [][2]json.RawMessage `json:"writes"`
	Cut    *int64               `json:"cut"`
}

// patched is an image with a variant's writes, cut to size.
type patched struct {
	r      io.ReaderAt
	size   int64
	writes []patch
}

type patch struct {
	off int64
	b   []byte
}

func (p *patched) ReadAt(b []byte, off int64) (int, error) {
	if off >= p.size {
		return 0, io.EOF
	}
	want := len(b)
	if int64(want) > p.size-off {
		b = b[:p.size-off]
	}
	n, err := p.r.ReadAt(b, off)
	for _, w := range p.writes {
		for i, c := range w.b {
			if at := w.off + int64(i) - off; at >= 0 && at < int64(n) {
				b[at] = c
			}
		}
	}
	if err == nil && n < want {
		err = io.EOF
	}
	return n, err
}

// counts counts the entries of each kind of difference or agreement,
// variantKinds the images and copies each kind of difference is in, and
// examples holds one of each.
var (
	counts       = map[string]int{}
	variantKinds = map[string]int{}
	examples     = map[string]string{}
)

// class returns err as text without its numbers and paths, to group by.
func class(err error) string {
	s := err.Error()
	var pe *fs.PathError
	if errors.As(err, &pe) {
		s = pe.Err.Error()
	}
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			if !strings.HasSuffix(b.String(), "N") {
				b.WriteRune('N')
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// errnoOf returns the name of the errno Linux gives where go-iso9660
// returns err.
func errnoOf(err error) string {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "ENOENT"
	case errors.Is(err, iso9660.ErrLoop):
		return "ELOOP"
	case errors.Is(err, iso9660.ErrCorrupt), errors.Is(err, io.ErrUnexpectedEOF):
		return "EIO"
	case strings.HasSuffix(err.Error(), "not a directory"):
		return "ENOTDIR"
	}
	return class(err)
}

type cmp struct {
	name  string
	log   []string
	fsys  *iso9660.FS
	shown int
	kinds map[string]bool
}

func (c *cmp) diff(kind, format string, args ...any) {
	counts[kind]++
	msg := fmt.Sprintf(format, args...)
	if !c.kinds[kind] {
		c.kinds[kind] = true
		variantKinds[kind]++
		if _, ok := examples[kind]; !ok {
			examples[kind] = c.name + ": " + msg
		}
	}
	if c.shown < 8 {
		fmt.Printf("%s: %s: %s\n", c.name, kind, msg)
	}
	c.shown++
}

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: compare IMAGES RESULTS [NAME...]")
		os.Exit(2)
	}
	images, results := os.Args[1], os.Args[2]
	rec, err := readRecording(images, results)
	if err != nil {
		fatal(err)
	}
	names := os.Args[3:]
	if len(names) == 0 {
		names = rec.names
	}
	bases := map[string]*os.File{}
	for _, name := range names {
		file, v, ok := rec.image(name)
		if !ok {
			fatal(fmt.Errorf("%s: not of the recording", name))
		}
		b, err := os.ReadFile(filepath.Join(results, name+".json"))
		if err != nil {
			fatal(err)
		}
		var res result
		if err := json.Unmarshal(b, &res); err != nil {
			fatal(fmt.Errorf("%s: %w", name, err))
		}
		f := bases[file]
		if f == nil {
			if f, err = rec.open(file); err != nil {
				fatal(err)
			}
			bases[file] = f
		}
		info, err := f.Stat()
		if err != nil {
			fatal(err)
		}
		img := &patched{r: f, size: info.Size()}
		if v.Cut != nil {
			img.size = *v.Cut
		}
		// As the loop device leaves out a last part sector.
		img.size &^= 511
		if img.writes, err = patches(v); err != nil {
			fatal(err)
		}
		compare(name, img, &res)
	}
	report(os.Stdout)
}

// report prints the kinds of differences, with an example of each, and
// the counts.
func report(w io.Writer) {
	fmt.Fprintln(w, "\nvariants of each kind of difference, and an example:")
	kinds := make([]string, 0, len(variantKinds))
	for k := range variantKinds {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	for _, k := range kinds {
		fmt.Fprintf(w, "%6d %s\n       %s\n", variantKinds[k], k, examples[k])
	}
	fmt.Fprintln(w, "\ncounts:")
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(w, "%6d %s\n", counts[k], k)
	}
}

// recording is what isokit.py's run recorded, of its info.json.
type recording struct {
	images string
	// names are of the images and variants recorded, in the order
	// recorded.
	names []string
	// files are the images' files by their names, and sums their sha256
	// by file.
	files    map[string]string
	sums     map[string]string
	variants map[string]variant
}

type info struct {
	Finished string `json:"finished"`
	Images   map[string]struct {
		File   string `json:"file"`
		Sha256 string `json:"sha256"`
	} `json:"images"`
	Variants       []string `json:"variants"`
	VariantsSha256 string   `json:"variants_sha256"`
}

// readRecording reads results/info.json, and of the variants recorded,
// images/variants.json, which must be what they were made of.
func readRecording(images, results string) (*recording, error) {
	b, err := os.ReadFile(filepath.Join(results, "info.json"))
	if err != nil {
		return nil, err
	}
	var in info
	if err := json.Unmarshal(b, &in); err != nil {
		return nil, fmt.Errorf("info.json: %w", err)
	}
	if in.Finished == "" {
		return nil, fmt.Errorf("%s is of a run that didn't finish", results)
	}
	r := &recording{
		images:   images,
		files:    map[string]string{},
		sums:     map[string]string{},
		variants: map[string]variant{},
	}
	for name, im := range in.Images {
		if name == "info" {
			return nil, errors.New("an image is recorded as info.json")
		}
		r.names = append(r.names, name)
		r.files[name] = im.File
		r.sums[im.File] = im.Sha256
	}
	sort.Strings(r.names)
	if len(in.Variants) == 0 {
		return r, nil
	}
	vb, err := os.ReadFile(filepath.Join(images, "variants.json"))
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(vb); hex.EncodeToString(sum[:]) != in.VariantsSha256 {
		return nil, errors.New("variants.json isn't the one the variants were recorded of")
	}
	var vs []variant
	if err := json.Unmarshal(vb, &vs); err != nil {
		return nil, fmt.Errorf("variants.json: %w", err)
	}
	all := map[string]variant{}
	for _, v := range vs {
		all[v.Name] = v
	}
	for _, name := range in.Variants {
		v, ok := all[name]
		if !ok {
			return nil, fmt.Errorf("variants.json has no variant %s", name)
		}
		r.names = append(r.names, name)
		r.variants[name] = v
	}
	return r, nil
}

// image returns the file of the image name was recorded of, and of a
// variant, its writes.
func (r *recording) image(name string) (string, variant, bool) {
	if v, ok := r.variants[name]; ok {
		return v.Base, v, true
	}
	file, ok := r.files[name]
	return file, variant{}, ok
}

// open opens an image's file, which must be as it was recorded.
func (r *recording) open(file string) (*os.File, error) {
	want, ok := r.sums[file]
	if !ok {
		return nil, fmt.Errorf("%s wasn't recorded", file)
	}
	f, err := os.Open(filepath.Join(r.images, file))
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return nil, err
	}
	if hex.EncodeToString(h.Sum(nil)) != want {
		f.Close()
		return nil, fmt.Errorf("%s isn't the image it was recorded of", file)
	}
	return f, nil
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "compare:", err)
	os.Exit(1)
}

// patches returns a variant's writes, each of an offset and hex bytes.
func patches(v variant) ([]patch, error) {
	var out []patch
	for _, w := range v.Writes {
		var p patch
		var h string
		if err := json.Unmarshal(w[0], &p.off); err != nil {
			return nil, fmt.Errorf("%s: %w", v.Name, err)
		}
		if err := json.Unmarshal(w[1], &h); err != nil {
			return nil, fmt.Errorf("%s: %w", v.Name, err)
		}
		b, err := hex.DecodeString(h)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", v.Name, err)
		}
		p.b = b
		out = append(out, p)
	}
	return out, nil
}

func compare(name string, img io.ReaderAt, res *result) {
	c := &cmp{name: name, log: res.KernelLog, kinds: map[string]bool{}}
	counts["images"]++
	fsys, err := iso9660.Open(img)
	switch {
	case res.DumpError != nil:
		c.diff("linux dump error", "%s", *res.DumpError)
		return
	case res.MountError != nil && !refused(res):
		// Of no file system's fault, as of no loop device.
		c.diff("linux mount setup fails", "status %d: %s", res.MountStatus, *res.MountError)
		return
	case res.MountError != nil && err == nil:
		c.diff("mount: linux fails, go-iso9660 opens", "%s: %s", *res.MountError, lastLog(res))
		return
	case res.MountError == nil && err != nil:
		c.diff("mount: linux mounts, go-iso9660 fails: "+class(err), "%v", err)
		return
	case err != nil:
		counts["both refuse"]++
		return
	}
	c.fsys = fsys
	if res.Truncated {
		counts["linux walk limit"]++
	}
	for i := range res.Entries {
		c.entry(&res.Entries[i])
	}
}

// refused reports whether Linux's isofs refused the file system, as it
// logs why, rather than the mount failing before it or timing out.
func refused(res *result) bool {
	return res.MountStatus != 124 && lastLog(res) != ""
}

// isofsMessage matches what isofs and the mount of an ISO 9660 file
// system log.
var isofsMessage = regexp.MustCompile(`(?i)isofs|iso ?9660`)

// lastLog returns the last line isofs logged.
func lastLog(res *result) string {
	for i := len(res.KernelLog) - 1; i >= 0; i-- {
		if isofsMessage.MatchString(res.KernelLog[i]) {
			return res.KernelLog[i]
		}
	}
	return ""
}

// fsPath returns the path of the hex path h, "." of the root, and whether
// fs.FS takes it.
func fsPath(h string) (string, bool) {
	raw, _ := hex.DecodeString(h)
	p := string(raw)
	if p == "" {
		p = "."
	}
	return p, fs.ValidPath(p)
}

func (c *cmp) entry(e *entry) {
	p, ok := fsPath(e.Path)
	if !ok {
		counts["entry: no path fs.FS takes"]++
		return
	}
	info, err := c.fsys.Lstat(p)
	switch {
	case e.StatError != "" && err == nil:
		c.diff("stat: linux fails, go-iso9660 doesn't: "+e.StatError, "%q: linux %s", p, e.StatError)
		return
	case e.StatError == "" && err != nil:
		c.diff("stat: go-iso9660 fails, linux doesn't: "+class(err), "%q: %v", p, err)
		return
	case err != nil && inItself(err) && e.StatError == "ELOOP":
		// As Linux's d_splice_alias refuses a directory in itself.
		counts["stat: both refuse a directory in itself"]++
		return
	case err != nil:
		if errnoOf(err) != e.StatError {
			c.diff("stat: both fail, of other errors", "%q: go-iso9660 %v, linux %s", p, err, e.StatError)
		} else {
			counts["stat: both fail"]++
		}
		return
	}
	st := info.Sys().(*iso9660.Stat)
	lx := e.Statx
	// Linux shows an owner of -1, which is no ID, as its overflow ID.
	for _, id := range []struct {
		what        string
		ours, linux *uint32
	}{{"uid", &st.UID, &lx.UID}, {"gid", &st.GID, &lx.GID}} {
		if *id.ours == noID && *id.linux == overflowID {
			counts[id.what+": linux shows -1 as the overflow ID"]++
			*id.linux = noID
		}
	}
	for _, f := range []struct {
		what        string
		ours, linux uint64
	}{
		{"mode", uint64(st.UnixMode), uint64(lx.Mode)},
		{"size", uint64(st.Size), uint64(lx.Size)},
		{"nlink", uint64(st.Nlink), uint64(lx.Nlink)},
		{"uid", uint64(st.UID), uint64(lx.UID)},
		{"gid", uint64(st.GID), uint64(lx.GID)},
		{"ino", st.Ino, lx.Ino},
	} {
		if f.ours != f.linux {
			c.diff(f.what, "%q: go-iso9660 %d linux %d", p, int64(f.ours), int64(f.linux))
		}
	}
	for _, t := range []struct {
		what  string
		ours  time.Time
		linux json.Number
	}{
		{"mtime", st.Mtime, lx.Mtime},
		{"atime", st.Atime, lx.Atime},
		{"ctime", st.Ctime, lx.Ctime},
	} {
		if ns := nanos(t.ours); ns != t.linux.String() {
			c.diff(t.what, "%q: go-iso9660 %s linux %s", p, ns, t.linux)
		}
	}
	if st.Mode&fs.ModeDevice != 0 && (st.Major != lx.RdevMajor || st.Minor != lx.RdevMinor) {
		c.diff("device", "%q: go-iso9660 %d,%d linux %d,%d", p, st.Major, st.Minor, lx.RdevMajor, lx.RdevMinor)
	}
	c.lookups(p, e)
	switch {
	case info.IsDir():
		c.dir(p, e)
	case st.Mode&fs.ModeSymlink != 0:
		c.link(p, e)
	case e.Read != nil:
		c.file(p, e.Read, lx.Size, st.UID == noID || st.GID == noID)
	}
}

// nanos returns t in nanoseconds since 1970, of any size.
func nanos(t time.Time) string {
	ns := new(big.Int).Mul(big.NewInt(t.Unix()), big.NewInt(1e9))
	return ns.Add(ns, big.NewInt(int64(t.Nanosecond()))).String()
}

// noID is the owner -1, which Linux shows as overflowID.
const (
	noID       = 1<<32 - 1
	overflowID = 65534
)

// logged reports whether the kernel logged s mounting or reading the
// image.
func (c *cmp) logged(s string) bool {
	return slices.ContainsFunc(c.log, func(l string) bool { return strings.Contains(l, s) })
}

func inItself(err error) bool { return strings.Contains(err.Error(), "is in itself") }

// lookups compares what other spellings of the name of the entry at p
// give looked up in its directory.
func (c *cmp) lookups(p string, e *entry) {
	dir := path.Dir(p)
	for h, lx := range e.Lookups {
		raw, _ := hex.DecodeString(h)
		alt := path.Join(dir, string(raw))
		if !fs.ValidPath(alt) || path.Base(alt) != string(raw) {
			counts["lookup: no path fs.FS takes"]++
			continue
		}
		info, err := c.fsys.Lstat(alt)
		switch {
		case lx.Error != "" && err == nil:
			c.diff("lookup: linux fails, go-iso9660 finds", "%q: linux %s, go-iso9660 inode %d",
				alt, lx.Error, info.Sys().(*iso9660.Stat).Ino)
		case lx.Error == "" && err != nil:
			c.diff("lookup: go-iso9660 fails, linux finds", "%q: go-iso9660 %v, linux inode %d", alt, err, *lx.Ino)
		case err != nil:
			if errnoOf(err) != lx.Error {
				c.diff("lookup: both fail, of other errors", "%q: go-iso9660 %v, linux %s", alt, err, lx.Error)
			} else {
				counts["lookup: both fail alike"]++
			}
		case lx.Ino == nil || info.Sys().(*iso9660.Stat).Ino != *lx.Ino:
			c.diff("lookup: other entries", "%q: go-iso9660 inode %d, linux %v", alt, info.Sys().(*iso9660.Stat).Ino, lx.Ino)
		default:
			counts["lookup: same entry"]++
		}
	}
}

func (c *cmp) dir(p string, e *entry) {
	if e.DepthLimit {
		return
	}
	// In the directory's order, as Linux lists it.
	des, err := readDir(c.fsys, p)
	var ours []string
	for _, d := range des {
		ours = append(ours, hex.EncodeToString([]byte(d.Name())))
	}
	theirs := e.Children
	prefix := len(theirs) <= len(ours) && slices.Equal(ours[:len(theirs)], theirs)
	switch {
	case err != nil && inItself(err):
		// As Linux lists a directory inside itself without end.
		counts["list: go-iso9660 refuses a directory in itself"]++
		return
	case e.ListError == "EIO" && err == nil && prefix && !c.logged("Corrupted directory entry"):
		// Linux's readdir fails at a name empty or of a slash, which
		// go-iso9660 leaves out, as verify_dirent_name refuses it.
		counts["list: linux fails at a name go-iso9660 leaves out"]++
		return
	case e.ListError != "" && err == nil:
		c.diff("list: linux fails, go-iso9660 doesn't: "+e.ListError, "%q: go-iso9660 %s linux %s",
			p, names(ours), names(theirs))
		return
	case e.ListError == "" && errors.Is(err, io.ErrUnexpectedEOF) && slices.Equal(ours, theirs):
		counts["list: go-iso9660 fails at the end of the image, linux ends there"]++
		return
	case e.ListError == "" && err != nil:
		c.diff("list: go-iso9660 fails, linux doesn't: "+class(err), "%q: %v, go-iso9660 %s linux %s",
			p, err, names(ours), names(theirs))
		return
	case e.ListError != "":
		if prefix {
			counts["list: both fail"]++
		} else {
			c.diff("list: both fail, of other names", "%q: go-iso9660 %v %s linux %s %s",
				p, err, names(ours), e.ListError, names(theirs))
		}
		return
	}
	if e.ListLimit && len(ours) > len(theirs) {
		ours = ours[:len(theirs)]
	}
	if !slices.Equal(ours, theirs) {
		c.diff("listing", "%q: %s", p, listDiff(ours, theirs))
	}
}

func readDir(fsys *iso9660.FS, p string) ([]fs.DirEntry, error) {
	f, err := fsys.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d, ok := f.(fs.ReadDirFile)
	if !ok {
		return nil, &fs.PathError{Op: "readdir", Path: p, Err: errors.New("not a directory")}
	}
	return d.ReadDir(-1)
}

// listDiff returns where two listings of hex names part, with the names
// only one of them has.
func listDiff(ours, theirs []string) string {
	i := 0
	for i < len(ours) && i < len(theirs) && ours[i] == theirs[i] {
		i++
	}
	only := func(a, b []string) string {
		var out []string
		for _, h := range a {
			if !slices.Contains(b, h) {
				n, _ := hex.DecodeString(h)
				out = append(out, fmt.Sprintf("%q", n))
			}
		}
		if len(out) > 6 {
			out = append(out[:6], fmt.Sprintf("...%d more", len(out)-6))
		}
		return "[" + strings.Join(out, " ") + "]"
	}
	at := func(hs []string) string {
		if i >= len(hs) {
			return "end"
		}
		n, _ := hex.DecodeString(hs[i])
		return fmt.Sprintf("%q", n)
	}
	return fmt.Sprintf("go-iso9660 %d linux %d, from %d go-iso9660 %s linux %s, only go-iso9660 %s, only linux %s",
		len(ours), len(theirs), i, at(ours), at(theirs), only(ours, theirs), only(theirs, ours))
}

// names returns hex names as text, the first and last few of many.
func names(hs []string) string {
	var out []string
	for i, h := range hs {
		if len(hs) > 12 && i == 6 {
			out = append(out, fmt.Sprintf("...%d more...", len(hs)-12))
		}
		if len(hs) > 12 && i >= 6 && i < len(hs)-6 {
			continue
		}
		b, _ := hex.DecodeString(h)
		out = append(out, fmt.Sprintf("%q", b))
	}
	return fmt.Sprintf("%d [%s]", len(hs), strings.Join(out, " "))
}

func (c *cmp) link(p string, e *entry) {
	target, err := c.fsys.ReadLink(p)
	switch {
	case e.LinkError != "" && err == nil:
		c.diff("readlink: linux fails, go-iso9660 doesn't: "+e.LinkError, "%q: go-iso9660 %q", p, target)
	case e.LinkError == "" && err != nil:
		c.diff("readlink: go-iso9660 fails, linux doesn't: "+class(err), "%q: %v", p, err)
	case err != nil:
		counts["readlink: both fail"]++
	case e.Link == nil:
		c.diff("readlink: not recorded", "%q", p)
	default:
		raw, _ := hex.DecodeString(*e.Link)
		if target != string(raw) {
			c.diff("readlink", "%q: go-iso9660 %q linux %q", p, target, raw)
		} else {
			counts["readlink: same"]++
		}
	}
}

// file compares the contents of the file at p, of size on Linux. noOwner
// is of a file of an owner or group of -1, of which Linux doesn't let root
// override the permissions.
func (c *cmp) file(p string, r *read, size int64, noOwner bool) {
	f, err := c.fsys.Open(p)
	if err != nil {
		if r.OpenError == "" {
			c.diff("open: go-iso9660 fails, linux doesn't", "%q: %v", p, err)
		}
		return
	}
	defer f.Close()
	switch {
	case r.OpenError == "EACCES" && noOwner:
		counts["open: linux refuses root a file of owner -1"]++
		return
	case r.OpenError != "":
		c.diff("open: linux fails, go-iso9660 doesn't", "%q: linux %s", p, r.OpenError)
		return
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f.(io.Reader), readCap))
	sum := hex.EncodeToString(h.Sum(nil))
	switch {
	case r.Error == "" && errors.Is(err, io.ErrUnexpectedEOF) && zerosAfter(h, n, r):
		// Linux trims a request that runs past the end of the device
		// and reads zeros there, in guard_bio_eod, and fails only one
		// that starts there.
		counts["read: linux reads zeros past the end of the image"]++
	case r.Error == "" && err != nil:
		c.diff("read: go-iso9660 fails, linux doesn't: "+class(err), "%q: after %d of %d: %v",
			p, n, r.Bytes, err)
	case r.Error != "" && err == nil:
		c.diff("read: linux fails, go-iso9660 doesn't", "%q: linux %s after %d, go-iso9660 read %d",
			p, r.Error, r.Bytes, n)
	case r.Error != "" && n == r.Bytes && sum != r.Sha256:
		c.diff("read: both fail, of other contents before", "%q: after %d: go-iso9660 %.12s linux %.12s",
			p, n, sum, r.Sha256)
	case r.Error != "":
		if n != r.Bytes {
			counts["read: both fail, at other offsets"]++
		} else {
			counts["read: both fail alike"]++
		}
	case n != r.Bytes || sum != r.Sha256:
		c.diff("contents", "%q: go-iso9660 %d %.12s linux %d %.12s", p, n, sum, r.Bytes, r.Sha256)
	}
	if t := r.Tail; t != nil {
		c.tail(p, f.(io.ReaderAt), t, size)
	}
}

// zerosAfter reports whether what Linux read is the n bytes h hashed
// and zeros after them.
func zerosAfter(h hash.Hash, n int64, r *read) bool {
	if n > r.Bytes {
		return false
	}
	if _, err := io.CopyN(h, zeros{}, r.Bytes-n); err != nil {
		return false
	}
	return hex.EncodeToString(h.Sum(nil)) == r.Sha256
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) {
	clear(b)
	return len(b), nil
}

// tail compares the end of a file longer than readCap, as isokit.py read
// it, to the end of the file of size on Linux.
func (c *cmp) tail(p string, f io.ReaderAt, t *tail, size int64) {
	b := make([]byte, min(max(size-t.Offset, 0), tailCap))
	n, err := f.ReadAt(b, t.Offset)
	if err == io.EOF && n == len(b) {
		err = nil
	}
	sum := sha256.Sum256(b[:n])
	switch {
	case t.Error == "" && err != nil:
		c.diff("tail: go-iso9660 fails, linux doesn't: "+class(err), "%q: at %d: %v", p, t.Offset, err)
	case t.Error != "" && err == nil:
		c.diff("tail: linux fails, go-iso9660 doesn't", "%q: at %d: linux %s", p, t.Offset, t.Error)
	case t.Error != "":
		counts["tail: both fail"]++
	case int64(n) != t.Bytes || hex.EncodeToString(sum[:]) != t.Sha256:
		c.diff("tail contents", "%q: at %d: go-iso9660 %d %.12x linux %d %.12s", p, t.Offset, n, sum, t.Bytes, t.Sha256)
	}
}
