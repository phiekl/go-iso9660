<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# go-iso9660

`pxy.se/go/iso9660` is a Go library that reads ISO 9660 file systems, as in
CD and DVD images, with their Rock Ridge and Joliet extensions and zisofs
compression. It follows Linux's isofs driver for names, attributes and
validation.

## Example

Walk an image and print each path and its size.

```go
import (
	"fmt"
	"io/fs"
	"os"

	"pxy.se/go/iso9660"
)

func listFiles(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	fsys, err := iso9660.Open(f)
	if err != nil {
		return err
	}
	return fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		fmt.Printf("%s\t%d\n", p, info.Size())
		return nil
	})
}
```

## What it reads

`Open` takes an `io.ReaderAt` and opens no files itself. It reads the volume
descriptors and the root directory. Logical blocks of 1024 and 2048 bytes
are read, as Linux reads them. High Sierra images and anything else return
`ErrNotISO9660`. `Detect` checks for the identifier of the first volume
descriptor, at 32 KiB.

At the end of an image, the `io.ReaderAt` may return `io.EOF` with a full
buffer. On a short read there, it may return `io.EOF` or
`io.ErrUnexpectedEOF`.

- `FS` implements `fs.FS`, `fs.ReadDirFS`, `fs.StatFS` and `fs.ReadLinkFS`.
  Names are Rock Ridge's where an image has them, or else Joliet's, or else
  the ISO 9660 names, lowercased and without a version of 1. Rock Ridge is
  used over Joliet unless the primary root directory is empty. Joliet names
  are looked up regardless of ASCII case and of dots at the end. Other
  names must match exactly. Associated files and the directories Rock Ridge
  relocates are left out of listings. The names of the last 8 directories a
  path was looked up in are kept in memory, where Linux keeps the entries it
  looked up. A Rock Ridge name that isn't valid UTF-8 is listed as it is
  recorded. `fs.FS` takes no path of it, and its entry is opened with
  `DirEntry.Open`.
- `fs.FileInfo.Sys` returns a `*Stat` with the mode, owners, links, device
  numbers, times and inode number Linux shows. Without Rock Ridge, entries
  have a mode of 0555 and owners of 0. Times have a precision of a second,
  or of 10 ms in Rock Ridge's long form. Damaged dates are counted in
  Linux's integer types, as Linux counts them. A symlink's size is of all
  of its target, which `ReadLink` and lookups end at a zero byte, as Linux
  does.
- A file of several sections reads as one, as Linux maps its blocks, and is
  listed by the name of its last record. As on Linux, a lookup takes the
  first record of the name, of any section, and the file from that record
  on. Where the records of a file's sections have other names, its listed
  name finds its last section alone. Its size is that of the records Linux
  reads from the first, which stops at the 101st record or empty block.
  Each section after the first is found by reading its own record, as on
  Linux, and once found is kept. A section whose record can't be read fails
  the read of its blocks, and its extents. A directory Rock Ridge relocates
  is read where it belongs in the tree. A zisofs file reads decompressed.
  As on Linux, a stream is read a block of the image at a time, and where
  it fails, the 4 KiB pages decompressed before the one it fails in read. A
  wrong checksum returns `ErrCorrupt` from the page the stream ends in.
  Where the stream's data fills its last page in a block of the image
  before the checksum, Linux doesn't read the checksum, and neither does
  go-iso9660. An interleaved file reads as empty, as on Linux.
- A file's blocks are read only as far as Linux reads them, up to the block
  that the byte 4095 past its size falls in, which may be in the 4 KiB page
  after the one its size ends in. A zisofs stream recorded past that block
  returns `ErrCorrupt`. For a zisofs file that size is the decompressed
  one. As on Linux, the streams of a damaged image can then be read from
  beyond the file's recorded extent, up to that limit.
- `DirEntry.Extents` describes where a file's data can be read in place. It
  returns `ErrCompressed` for a zisofs file.
- Damaged Rock Ridge entries are taken as Linux takes them. Attributes read
  before the damage are kept, and an entry whose name can't be read is left
  out. A damaged directory record ends a listing with `ErrCorrupt`. As on
  Linux, a name looked up that isn't before it, or before the end of the
  image, returns `fs.ErrNotExist`. A directory inside itself returns
  `ErrCorrupt` when opened.

## Differences from Linux

- Linux ends a listing without an error where a directory runs past the end
  of the image. go-iso9660 returns the entries before it and
  `io.ErrUnexpectedEOF`.
- Names that are empty, `.`, `..` or have a slash are left out of listings.
- Linux lists a directory inside itself without end. go-iso9660 refuses it.
- Linux leaves an entry out of a listing where a block of its Rock Ridge
  entries fails to read. go-iso9660 returns the error of the
  `io.ReaderAt`.
- Linux takes an SP or ER entry anywhere as applying to the whole image.
  go-iso9660 reads them in the root directory only.
- A zisofs block whose stream ends early reads as zeros after it.
- Where one of the zisofs blocks smaller than a 4 KiB page fails, Linux
  fails the whole page. go-iso9660 fails that block only.
- Linux converts Joliet names to the character set of its `iocharset`
  option, or of the kernel's `CONFIG_NLS_DEFAULT`, and shows a character
  that set lacks as `?`. go-iso9660 converts them to UTF-8, as Linux does
  with `iocharset=utf8`.
- The volume descriptors are read from sector 16 of the image. Linux reads
  those of the last session of a multisession disc in a drive.
- Linux shows an owner or group of 4294967295, which is no ID, as its
  overflow ID, 65534 by default, and doesn't let root override the
  permissions of such a file. go-iso9660 returns 4294967295.
- Linux reads zeros past the end of the image where a read runs on from a
  block before it, as its page cache groups the blocks it reads.
  go-iso9660 returns `io.ErrUnexpectedEOF` there.

## Testing

```
make test
make vet
ISO9660_REQUIRE_TOOLS=1 make test
make fuzz                    # FUZZTIME defaults to 10s
```

Fixture tests build images with xorriso and compare them with the files they
were built from, on Unix systems other than AIX and Solaris. Set
`ISO9660_REQUIRE_TOOLS=1` to fail if xorriso is missing. Other tests build
images of structures xorriso doesn't write, such as files of several
sections and damaged records. A matrix test parses Rock Ridge names,
attributes and symlink targets over chains of continuation areas, with each
fault at each area, and checks the results against what Linux gives.
Another lays out the records of a file of several sections in a row, across
blocks and past empty blocks, up to and past the 101 Linux reads, and checks
that a read finds the sections the reads before it found. Fuzz tests
check that listings, reads and extents agree, and that a read of the image
that fails, once or for good, fails only what needs it, with its error.

See the [Linux comparison guide](linux/README.md) for recording isofs
results and checking them against go-iso9660.

## Conventions

Return errors for expected failures. A panic means there is a bug.
