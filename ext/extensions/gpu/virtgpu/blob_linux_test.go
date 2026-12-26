// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//go:build linux && !android

package virtgpu

import (
	"bytes"
	"testing"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
)

// TestBlobDataFDRoutesToImportedRegion is the Linux systrap regression for the
// VirGL blob mmap fault. The Linux importer retains a sealed, CLOEXEC duplicate
// of the renderer descriptor; blob.DataFD must return that live region
// descriptor for valid guest ranges instead of ENODEV, so systrap
// subprocess.MapFile can MAP_SHARED it into the stub. The test uses a real
// sealed memfd and the same mmap/munmap boundary MapFile relies on, without a
// GPU or the full systrap engine.
func TestBlobDataFDRoutesToImportedRegion(t *testing.T) {
	const (
		hostSize  = 0x8000
		guestSize = 0x4000
	)

	d := &Device{
		limits: Limits{}.withDefaults(),
		budget: blobBudget{limit: defaultBlobBytes},
		blobs:  map[*blob]struct{}{},
	}
	// The lightweight device skips RegisterWithImporter. Inject the same
	// page-aligned Linux importer the fixture uses: the production 16 KiB
	// mapping alignment targets macOS and 16 KiB Linux hosts, while a 4 KiB
	// test host maps memfd views at page granularity.
	d.importer = testImporter(Limits{})
	if d.importer == nil {
		t.Fatal("Linux test importer is nil")
	}

	// allocFakeShm returns a real F_SEAL_SHRINK memfd, one host mapping of it,
	// and the owning handle. newBlob takes ownership of the handle and closes it.
	handle, view, err := allocFakeShm(hostSize)
	if err != nil {
		t.Fatalf("allocFakeShm: %v", err)
	}
	defer unmapFakeShm(view)

	reserved := roundUpBlobSize(guestSize)
	if err := d.budget.reserve(reserved); err != nil {
		t.Fatalf("budget.reserve(%#x): %v", reserved, err)
	}
	b, err := newBlob(d, handle, guestSize, reserved)
	if err != nil {
		d.budget.release(reserved)
		t.Fatalf("newBlob: %v", err)
	}
	// b starts with one owner (the GEM handle). The release phase decOwners
	// exactly once; do not defer a second decOwner.

	fr := memmap.FileRange{Start: 0, End: guestSize}

	// Upper bound and well-formedness. The host object carries alignment
	// padding in [guestSize, hostSize); DataFD must not export that padding.
	for _, tc := range []struct {
		name string
		r    memmap.FileRange
	}{
		{"start at guest size into padding", memmap.FileRange{Start: guestSize, End: guestSize + 0x1000}},
		{"whole host including padding", memmap.FileRange{Start: 0, End: hostSize}},
		{"empty range", memmap.FileRange{Start: 0x1000, End: 0x1000}},
		{"inverted range", memmap.FileRange{Start: 0x3000, End: 0x2000}},
	} {
		fdNum, derr := b.DataFD(tc.r)
		if fdNum != -1 || !linuxerr.Equals(linuxerr.EINVAL, derr) {
			t.Errorf("%s: DataFD(%+v) = (%d, %v), want (-1, EINVAL)", tc.name, tc.r, fdNum, derr)
		}
	}

	// Non-executable contract. DataFD has no prot argument; the gate before
	// systrap MapFile is ConfigureMMap (Translate and MapInternal refuse
	// execute too). Explicit execute is refused, and a writable mapping drops
	// MaxPerms.Execute so the returned descriptor can never back guest code.
	execOpts := &memmap.MMapOpts{
		Perms:    hostarch.AccessType{Read: true, Execute: true},
		MaxPerms: hostarch.AccessType{Read: true, Write: true, Execute: true},
	}
	if cerr := b.ConfigureMMap(execOpts); !linuxerr.Equals(linuxerr.EACCES, cerr) {
		t.Errorf("ConfigureMMap(Execute) err = %v, want EACCES", cerr)
	}
	rwOpts := &memmap.MMapOpts{
		Perms:    hostarch.AccessType{Read: true, Write: true},
		MaxPerms: hostarch.AccessType{Read: true, Write: true, Execute: true},
	}
	if cerr := b.ConfigureMMap(rwOpts); cerr != nil {
		t.Errorf("ConfigureMMap(ReadWrite): %v", cerr)
	} else if rwOpts.MaxPerms.Execute {
		t.Errorf("ConfigureMMap left MaxPerms.Execute set; imported blobs are never executable")
	}

	// Happy path: DataFD returns the importer's retained CLOEXEC duplicate.
	// Hold page references as the memmap.File.DataFD precondition requires.
	b.IncRef(fr, 0)
	fdNum, derr := b.DataFD(fr)
	if derr != nil || fdNum < 0 {
		b.DecRef(fr)
		t.Fatalf("DataFD([0,%#x)) = (%d, %v), want the retained region fd", guestSize, fdNum, derr)
	}
	// newBlob closed the original renderer/worker descriptor. The returned fd
	// is the importer's own duplicate, not that raw handle.
	if _, rerr := handle.RawHandle(); rerr == nil {
		t.Errorf("newBlob kept the original renderer descriptor open; DataFD must use the retained duplicate")
	}

	pattern := bytes.Repeat([]byte{0xA5}, 256)
	copy(view, pattern)

	// This is the mmap systrap subprocess.MapFile performs: MAP_SHARED of the
	// DataFD descriptor at the blob offset. The original renderer fd is closed,
	// but the retained duplicate and the existing mappings keep the memfd and
	// its contents alive.
	mapped, merr := unix.Mmap(fdNum, 0, int(guestSize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if merr != nil {
		b.DecRef(fr)
		t.Fatalf("mmap retained DataFD descriptor: %v", merr)
	}
	if !bytes.Equal(mapped[:len(pattern)], pattern) {
		t.Errorf("mapping of DataFD fd did not see the renderer's shared contents")
	}
	// MAP_SHARED coherence through the retained descriptor.
	mapped[0] = 0x5A
	if view[0] != 0x5A {
		t.Errorf("renderer view did not observe write through the DataFD mapping: view[0]=%#x", view[0])
	}
	if merr := unix.Munmap(mapped); merr != nil {
		t.Errorf("Munmap DataFD mapping: %v", merr)
	}
	b.DecRef(fr)

	// No use after release. Drop the sole GEM owner. With no page references
	// left, MmapFileRefs closes the view, unmapView nils the region, and the
	// importer releases the duplicate descriptor. DataFD must not hand back a
	// closed or reused fd.
	b.decOwner()
	if got := d.BlobBytes(); got != 0 {
		t.Errorf("BlobBytes after release = %#x, want 0", got)
	}
	fd2, err2 := b.DataFD(fr)
	if fd2 != -1 || err2 == nil {
		t.Errorf("DataFD after release = (%d, %v), want (-1, error)", fd2, err2)
	} else if !linuxerr.Equals(linuxerr.EIO, err2) {
		t.Errorf("DataFD after release err = %v, want EIO for a released region", err2)
	}
}
