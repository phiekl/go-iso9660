// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

//go:build unix && !aix && !solaris

package iso9660

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/fstest"
	"time"
)

// xorriso runs xorriso with args, skipping the test where it isn't
// installed, or failing it where ISO9660_REQUIRE_TOOLS is set.
func xorriso(t *testing.T, args ...string) {
	t.Helper()
	if _, err := exec.LookPath("xorriso"); err != nil {
		if os.Getenv("ISO9660_REQUIRE_TOOLS") != "" {
			t.Fatal(err)
		}
		t.Skip("xorriso is not installed")
	}
	cmd := exec.Command("xorriso", append([]string{"-no_rc"}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("xorriso %q: %v\n%s", args, err, out)
	}
}

// sourceTree writes a tree of what Rock Ridge records and returns its
// path.
func sourceTree(t *testing.T) string {
	t.Helper()
	src := t.TempDir()
	write := func(name, data string, mode os.FileMode) {
		p := filepath.Join(src, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	write("empty", "", 0o644)
	write("small.txt", "small\n", 0o644)
	write("blocks", strings.Repeat("0123456789abcdef", 400), 0o600)
	write("exec", "#!/bin/sh\n", 0o755)
	write("setuid", "s", 0o4755)
	write("Mixed Case.TXT", "case", 0o644)
	write("smörgåsbord.txt", "unicode", 0o644)
	write(strings.Repeat("long", 40), "long name", 0o644)
	write("compressible", strings.Repeat("compress me ", 30000), 0o644)
	write("a/b/c/d/e/f/g/h/i/deep", "deep", 0o644)
	if err := os.Mkdir(filepath.Join(src, "emptydir"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(src, "sticky"), 0o1777); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(src, "sticky"), 0o1777); err != nil {
		t.Fatal(err)
	}
	for name, target := range map[string]string{
		"rel":      "small.txt",
		"abs":      "/a/b/c",
		"dangling": "../nowhere/../at all",
		"dirlink":  "a/b",
		"longlink": strings.Repeat("x/", 200) + "end",
	} {
		if err := os.Symlink(target, filepath.Join(src, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := syscall.Mkfifo(filepath.Join(src, "fifo"), 0o640); err != nil {
		t.Fatal(err)
	}
	when := time.Date(2021, 3, 4, 5, 6, 7, 800_000_000, time.UTC)
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.Type()&fs.ModeSymlink != 0 {
			return err
		}
		when = when.Add(time.Hour)
		return os.Chtimes(p, when, when)
	})
	if err != nil {
		t.Fatal(err)
	}
	return src
}

// compareTree checks that fsys has the files of src, with their modes,
// owners, times, sizes, data and targets, as Rock Ridge records them.
func compareTree(t *testing.T, fsys *FS, src string) {
	t.Helper()
	seen := map[string]bool{}
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		rel = filepath.ToSlash(rel)
		want, err := os.Lstat(p)
		if err != nil {
			return err
		}
		seen[rel] = true
		info, err := fsys.Lstat(rel)
		if err != nil {
			t.Errorf("%s: %v", rel, err)
			return nil
		}
		st := info.Sys().(*Stat)
		sys := want.Sys().(*syscall.Stat_t)
		if st.UnixMode != uint32(sys.Mode) || st.UID != sys.Uid || st.GID != sys.Gid {
			t.Errorf("%s: mode %o, owners %d:%d, want %o, %d:%d", rel, st.UnixMode, st.UID, st.GID, sys.Mode, sys.Uid, sys.Gid)
		}
		if rel != "." && !st.Mtime.Equal(want.ModTime().Truncate(time.Second)) {
			t.Errorf("%s: mtime %v, want %v", rel, st.Mtime, want.ModTime())
		}
		switch {
		case want.Mode().IsRegular():
			b, err := fs.ReadFile(fsys, rel)
			data, _ := os.ReadFile(p)
			if err != nil || !bytes.Equal(b, data) || st.Size != want.Size() {
				t.Errorf("%s: %d bytes, %v, size %d, want %d", rel, len(b), err, st.Size, len(data))
			}
		case want.Mode()&fs.ModeSymlink != 0:
			target, err := fsys.ReadLink(rel)
			wantTarget, _ := os.Readlink(p)
			if err != nil || target != wantTarget || st.Size != int64(len(wantTarget)) {
				t.Errorf("%s -> %q, %v, size %d, want %q", rel, target, err, st.Size, wantTarget)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			t.Errorf("%s: %v", p, err)
			return nil
		}
		if !seen[p] {
			t.Errorf("%s: not in the source", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestXorrisoRockRidge(t *testing.T) {
	src := sourceTree(t)
	dir := t.TempDir()
	for name, args := range map[string][]string{
		"joliet": {"-joliet", "on"},
		// Deep directories relocated, to rr_moved, hidden.
		"relocated": {"-compliance", "deep_paths_off", "-rr_reloc_dir", "rr_moved"},
		"zisofs":    {"-zisofs", "default", "-set_filter_r", "--zisofs", "/compressible", "--"},
		"level3":    {"-compliance", "iso_9660_level=3"},
	} {
		t.Run(name, func(t *testing.T) {
			img := filepath.Join(dir, name+".iso")
			// The filter is set once the tree is mapped.
			xorriso(t, append([]string{"-outdev", img, "-map", src, "/"}, args...)...)
			f, err := os.Open(img)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			fsys, err := Open(f)
			if err != nil {
				t.Fatal(err)
			}
			if !fsys.RockRidge() || fsys.JolietLevel() != 0 {
				t.Errorf("RockRidge %v, JolietLevel %d", fsys.RockRidge(), fsys.JolietLevel())
			}
			compareTree(t, fsys, src)
			if st, err := fsys.Lstat("compressible"); err != nil || st.Sys().(*Stat).Compressed != (name == "zisofs") {
				t.Errorf("compressible: %v, %v", st, err)
			}
		})
	}

	// Of no symlinks to nothing, which fstest.TestFS takes as errors.
	img := filepath.Join(dir, "fstest.iso")
	xorriso(t, "-outdev", img, "-map", src, "/", "-rm", "/dangling", "/longlink", "--", "-zisofs", "default", "-set_filter_r", "--zisofs", "/compressible", "--")
	f, err := os.Open(img)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fsys, err := Open(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := fstest.TestFS(fsys, "small.txt", "a/b/c/d/e/f/g/h/i/deep", "rel", "compressible"); err != nil {
		t.Error(err)
	}
}

func TestXorrisoJoliet(t *testing.T) {
	src := sourceTree(t)
	img := filepath.Join(t.TempDir(), "joliet.iso")
	xorriso(t, "-outdev", img, "-map", src, "/", "-rockridge", "off", "-joliet", "on", "-compliance", "joliet_long_names")
	f, err := os.Open(img)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fsys, err := Open(f)
	if err != nil {
		t.Fatal(err)
	}
	if fsys.RockRidge() || fsys.JolietLevel() == 0 {
		t.Errorf("RockRidge %v, JolietLevel %d", fsys.RockRidge(), fsys.JolietLevel())
	}
	// Joliet records no symlinks, FIFOs or modes, and names of up to 103
	// characters.
	for _, name := range []string{"small.txt", "Mixed Case.TXT", "smörgåsbord.txt", "a/b/c/d/e/f/g/h/i/deep", strings.Repeat("long", 40)[:103]} {
		info, err := fsys.Stat(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		data, _ := os.ReadFile(filepath.Join(src, name))
		if st := info.Sys().(*Stat); st.Mode != 0o555 || st.UID != 0 {
			t.Errorf("%s: %+v", name, st)
		}
		if name == strings.Repeat("long", 40)[:103] {
			data = []byte("long name")
		}
		if b, err := fs.ReadFile(fsys, name); err != nil || !bytes.Equal(b, data) {
			t.Errorf("%s: %q, %v", name, b, err)
		}
	}
	// Names are looked up regardless of case.
	if _, err := fsys.Stat("SMALL.TXT"); err != nil {
		t.Errorf("SMALL.TXT: %v", err)
	}
	for _, name := range []string{"rel", "fifo"} {
		if _, err := fsys.Lstat(name); err == nil {
			t.Errorf("%s in Joliet", name)
		}
	}
	if err := fstest.TestFS(fsys, "small.txt"); err != nil {
		t.Error(err)
	}
}

func TestXorrisoPlain(t *testing.T) {
	src := sourceTree(t)
	img := filepath.Join(t.TempDir(), "plain.iso")
	xorriso(t, "-outdev", img, "-map", src, "/", "-rockridge", "off")
	f, err := os.Open(img)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fsys, err := Open(f)
	if err != nil {
		t.Fatal(err)
	}
	if fsys.RockRidge() || fsys.JolietLevel() != 0 {
		t.Errorf("RockRidge %v, JolietLevel %d", fsys.RockRidge(), fsys.JolietLevel())
	}
	// Names of 8.3, lowercased, without their versions.
	names := names(t, fsys, ".")
	for _, want := range []string{"small.txt", "blocks", "exec", "a"} {
		if !slices.Contains(names, want) {
			t.Errorf("%s not in %q", want, names)
		}
	}
	if got := readFile(t, fsys, "a/b/c/d/e/f/g/h/i/deep"); got != "deep" {
		t.Errorf("deep %q", got)
	}
	if err := fstest.TestFS(fsys, "small.txt"); err != nil {
		t.Error(err)
	}
}
