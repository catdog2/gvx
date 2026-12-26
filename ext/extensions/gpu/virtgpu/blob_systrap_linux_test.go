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
	stdcontext "context"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	pkgcontext "z.gfire.dev/gvx/pkg/context"
	"z.gfire.dev/gvx/pkg/cpuid"
	"z.gfire.dev/gvx/pkg/errors/linuxerr"
	"z.gfire.dev/gvx/pkg/hostarch"
	"z.gfire.dev/gvx/pkg/safemem"
	"z.gfire.dev/gvx/pkg/sentry/arch"
	"z.gfire.dev/gvx/pkg/sentry/memmap"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap"
)

const (
	// blobStubCodeVA, blobStubStackVA, and blobStubDataVA are the guest
	// addresses of the code, stack, and mapped blob in the systrap stub.
	blobStubCodeVA  = hostarch.Addr(0x10000000)
	blobStubStackVA = hostarch.Addr(0x10002000)
	blobStubDataVA  = hostarch.Addr(0x20000000)

	blobStubInitialByte  = byte(0x11)
	blobStubProducerByte = byte(0x22)

	// blobStubProducerEnv marks the re-executed test binary as the producer
	// child. The child receives the imported blob descriptor as fd 3.
	blobStubProducerEnv = "GVX_BLOB_SYSTRAY_PRODUCER"
	blobStubProducerFD  = 3
)

// blobStubReadCode returns position-independent guest code that reads one byte
// from blobStubDataVA and exits with that byte as the syscall argument. The
// instruction bytes match the arm64 and amd64 read sequence used by the
// systrap coherence harness.
func blobStubReadCode() []byte {
	switch runtime.GOARCH {
	case "arm64":
		return []byte{
			0x01, 0x00, 0xa4, 0xd2, // mov x1, #0x20000000
			0x20, 0x00, 0x40, 0x39, // ldrb w0, [x1]
			0xa8, 0x0b, 0x80, 0xd2, // movz x8, #93
			0x01, 0x00, 0x00, 0xd4, // svc #0
		}
	case "amd64":
		return []byte{
			0x48, 0xc7, 0xc7, 0x00, 0x00, 0x00, 0x20, // mov rdi, 0x20000000
			0x8b, 0x07, // mov eax, [rdi]
			0x89, 0xc7, // mov edi, eax
			0xb8, 0x3c, 0x00, 0x00, 0x00, // mov eax, 60
			0x0f, 0x05, // syscall
		}
	default:
		return nil
	}
}

// blobStubTestFile is a memmap.File over a memfd page used for guest code and
// stack mappings in the systrap stub. It exposes DataFD, which is the only
// path platform.AddressSpace.MapFile uses on a direct 4 KiB systrap host.
type blobStubTestFile struct {
	memmap.DefaultMemoryType
	memmap.NoBufferedIOFallback
	fd   int
	view []byte
	size uint64
}

func (f *blobStubTestFile) IncRef(memmap.FileRange, uint32) {}
func (f *blobStubTestFile) DecRef(memmap.FileRange)         {}

func (f *blobStubTestFile) MapInternal(fr memmap.FileRange, _ hostarch.AccessType) (safemem.BlockSeq, error) {
	if fr.Start >= fr.End || fr.End > f.size {
		return safemem.BlockSeq{}, linuxerr.EINVAL
	}
	return safemem.BlockSeqOf(safemem.BlockFromSafeSlice(f.view[fr.Start:fr.End])), nil
}

func (f *blobStubTestFile) DataFD(fr memmap.FileRange) (int, error) {
	if !fr.WellFormed() || fr.Length() == 0 || fr.End > f.size {
		return -1, linuxerr.EINVAL
	}
	return f.fd, nil
}

func (f *blobStubTestFile) FD() int { return f.fd }

func newBlobStubTestFile(t *testing.T, name string, content []byte) *blobStubTestFile {
	t.Helper()
	size := uint64(hostarch.PageSize)
	if uint64(len(content)) > size {
		t.Fatalf("%s content length = %d, want <= %d", name, len(content), size)
	}
	fd, err := unix.MemfdCreate(name, unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatalf("MemfdCreate(%s): %v", name, err)
	}
	if err := unix.Ftruncate(fd, int64(size)); err != nil {
		unix.Close(fd)
		t.Fatalf("Ftruncate(%s, %#x): %v", name, size, err)
	}
	view, err := unix.Mmap(fd, 0, int(size), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		unix.Close(fd)
		t.Fatalf("Mmap(%s): %v", name, err)
	}
	copy(view, content)
	t.Cleanup(func() {
		if err := unix.Munmap(view); err != nil {
			t.Errorf("Munmap(%s): %v", name, err)
		}
		if err := unix.Close(fd); err != nil {
			t.Errorf("Close(%s): %v", name, err)
		}
	})
	return &blobStubTestFile{fd: fd, view: view, size: size}
}

// blobStubGuestMM is the minimal MemoryManager that platform.Context.Switch
// needs in the direct 4 KiB systrap mode. The harness does not use the guest
// memory manager for faults or sub-block population.
type blobStubGuestMM struct {
	platform.MemoryManager
	as platform.AddressSpace
}

func (m blobStubGuestMM) AddressSpace() platform.AddressSpace { return m.as }

func (blobStubGuestMM) PopulateSubBlock(pkgcontext.Context, hostarch.Addr) bool { return false }

func runBlobStubGuestRead(t *testing.T, p *systrap.Systrap, as platform.AddressSpace) uint64 {
	t.Helper()
	var (
		guestArch arch.Arch
		wantSysno uintptr
	)
	switch runtime.GOARCH {
	case "amd64":
		guestArch = arch.AMD64
		wantSysno = 60 // exit
	case "arm64":
		guestArch = arch.ARM64
		wantSysno = 93 // exit
	default:
		t.Fatalf("unsupported guest architecture %s", runtime.GOARCH)
	}
	ac := arch.New(guestArch)
	ac.SetIP(uintptr(blobStubCodeVA))
	ac.SetStack(uintptr(blobStubStackVA) + uintptr(hostarch.PageSize) - 0x100)

	ctx := p.NewContext(pkgcontext.Background())
	defer ctx.Release()
	si, _, err := ctx.Switch(pkgcontext.Background(), blobStubGuestMM{as: as}, ac, -1)
	if err != nil || si != nil {
		t.Fatalf("guest Switch = (signal %v, err %v), want exit syscall stop", si, err)
	}
	ac.SyscallSaveOrig()
	if got := ac.SyscallNo(); got != wantSysno {
		t.Fatalf("guest syscall number = %d, want %d (exit)", got, wantSysno)
	}
	return uint64(ac.SyscallArgs()[0].Value)
}

// TestBlobStubProducerChild is the separate producer process. It is skipped in
// the normal test run and acts only when the parent sets blobStubProducerEnv.
func TestBlobStubProducerChild(t *testing.T) {
	if os.Getenv(blobStubProducerEnv) == "" {
		t.Skip("producer child mode only")
	}
	var st unix.Stat_t
	if err := unix.Fstat(blobStubProducerFD, &st); err != nil {
		t.Fatalf("Fstat(producer fd %d): %v", blobStubProducerFD, err)
	}
	seals, err := unix.FcntlInt(uintptr(blobStubProducerFD), unix.F_GET_SEALS, 0)
	if err != nil {
		t.Fatalf("F_GET_SEALS(producer fd %d): %v", blobStubProducerFD, err)
	}
	if seals&unix.F_SEAL_SHRINK == 0 {
		t.Fatalf("producer fd %d seals = %#x, want F_SEAL_SHRINK set", blobStubProducerFD, seals)
	}
	if st.Size < int64(hostarch.PageSize) {
		t.Fatalf("producer backing size = %d, want at least %d", st.Size, hostarch.PageSize)
	}
	mapped, err := unix.Mmap(blobStubProducerFD, 0, int(hostarch.PageSize), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	if err != nil {
		t.Fatalf("Mmap(producer fd %d): %v", blobStubProducerFD, err)
	}
	mapped[0] = blobStubProducerByte
	if err := unix.Munmap(mapped); err != nil {
		t.Fatalf("Munmap(producer mapping): %v", err)
	}
}

func runBlobStubProducer(t *testing.T, fdNum int) {
	t.Helper()
	// DataFD returns the importer's borrowed descriptor. Duplicate it so the
	// producer harness owns the copy and closes only that duplicate.
	dupFD, err := unix.FcntlInt(uintptr(fdNum), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("duplicate producer descriptor %d: %v", fdNum, err)
	}
	producerFile := os.NewFile(uintptr(dupFD), "blob-stub-producer-memfd")
	if producerFile == nil {
		_ = unix.Close(dupFD)
		t.Fatalf("NewFile(producer fd %d) returned nil", dupFD)
	}
	defer func() {
		if err := producerFile.Close(); err != nil {
			t.Errorf("Close(producer duplicate): %v", err)
		}
	}()

	ctx, cancel := stdcontext.WithTimeout(stdcontext.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBlobStubProducerChild$", "-test.v")
	cmd.Env = append(os.Environ(), blobStubProducerEnv+"=1")
	cmd.ExtraFiles = []*os.File{producerFile}
	out, err := cmd.CombinedOutput()
	if ctx.Err() == stdcontext.DeadlineExceeded {
		t.Fatalf("separate producer process timed out:\n%s", out)
	}
	if err != nil {
		t.Fatalf("separate producer process failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestBlobStubProducerChild")) {
		t.Fatalf("separate producer process did not report PASS:\n%s", out)
	}
}

// TestBlobSystrapStubImportedMappingLifetime covers the Linux systrap stub
// mapping of a sealed renderer memfd imported through the real mappable virgl
// resource and blob path. A separate process writes the backing while the
// guest mapping is live, and the guest reads the initial and producer values
// through the real stub mapping. Closing the GEM handle leaves the mapping and
// backing alive, and the last page reference releases the imported view.
func TestBlobSystrapStubImportedMappingLifetime(t *testing.T) {
	code := blobStubReadCode()
	if code == nil {
		t.Skipf("systrap guest read code is not defined for %s", runtime.GOARCH)
	}
	if pageSize := unix.Getpagesize(); pageSize != int(hostarch.PageSize) {
		t.Skipf("standard direct 4 KiB systrap requires host page size %d, got %d", hostarch.PageSize, pageSize)
	}

	cpuid.Initialize()
	p, err := systrap.New(platform.Options{})
	if err != nil {
		t.Skipf("systrap engine unavailable on this host: %v", err)
	}
	if blockSize := p.HostBlockSize(); blockSize != 0 {
		t.Skipf("standard direct 4 KiB systrap requires no host block layer, got host block size %d", blockSize)
	}
	t.Logf("systrap direct mode: host page size %d, host block size %d", unix.Getpagesize(), p.HostBlockSize())

	as, err := p.NewAddressSpace(platform.AddressSpaceOptions{DisableSyscallPatching: true})
	if err != nil {
		t.Fatalf("NewAddressSpace: %v", err)
	}
	defer as.Release()

	pageSize := uint64(hostarch.PageSize)
	pageFR := memmap.FileRange{Start: 0, End: pageSize}

	codeFile := newBlobStubTestFile(t, "blob-stub-code", code)
	if err := as.MapFile(blobStubCodeVA, codeFile, pageFR, hostarch.AccessType{Read: true, Execute: true}, false); err != nil {
		t.Fatalf("MapFile code: %v", err)
	}
	defer as.Unmap(blobStubCodeVA, pageSize)

	stackFile := newBlobStubTestFile(t, "blob-stub-stack", nil)
	if err := as.MapFile(blobStubStackVA, stackFile, pageFR, hostarch.ReadWrite, false); err != nil {
		t.Fatalf("MapFile stack: %v", err)
	}
	defer as.Unmap(blobStubStackVA, pageSize)

	fake := newFakeVirglRenderer()
	node := newTestNode(t, fake)
	fd := node.openVirgl(t)
	defer fd.DecRef(node.ctx)

	guestSize := uint64(hostarch.PageSize)
	res := mustCreateResource(t, node, fd, virtgpuResourceCreate{Size: uint32(guestSize)})
	if got, want := node.dev.BlobBytes(), roundUpBlobSize(guestSize); got != want {
		t.Fatalf("BlobBytes after create = %#x, want %#x", got, want)
	}
	view := fake.blobMemory(res.ResHandle)
	if len(view) < int(guestSize) {
		t.Fatalf("renderer blob view length = %d, want at least %d", len(view), guestSize)
	}
	view[0] = blobStubInitialByte

	off := mustMapOffset(t, node, fd, res.BoHandle)
	opts := memmap.MMapOpts{
		Offset:   off,
		Length:   guestSize,
		Perms:    hostarch.ReadWrite,
		MaxPerms: hostarch.ReadWrite,
	}
	if err := fd.ConfigureMMap(node.ctx, &opts); err != nil {
		t.Fatalf("ConfigureMMap: %v", err)
	}
	mappingAlive := true
	defer func() {
		if mappingAlive {
			opts.MappingIdentity.DecRef(node.ctx)
		}
	}()

	req := memmap.MappableRange{Start: 0, End: guestSize}
	ts, err := opts.Mappable.Translate(node.ctx, req, req, hostarch.ReadWrite)
	if err != nil {
		t.Fatalf("Translate: %v", err)
	}
	if len(ts) != 1 || ts[0].File == nil {
		t.Fatalf("Translate = %+v, want one translation with a file", ts)
	}
	blobFile := ts[0].File
	fr := ts[0].FileRange()
	blobFile.IncRef(fr, 0)
	pageRefAlive := true
	defer func() {
		if pageRefAlive {
			blobFile.DecRef(fr)
		}
	}()

	if err := as.MapFile(blobStubDataVA, blobFile, fr, ts[0].Perms, false); err != nil {
		t.Fatalf("MapFile imported blob: %v", err)
	}
	dataMapped := true
	defer func() {
		if dataMapped {
			as.Unmap(blobStubDataVA, fr.Length())
		}
	}()

	if got := runBlobStubGuestRead(t, p, as); got != uint64(blobStubInitialByte) {
		t.Fatalf("guest first read = %#x, want %#x", got, blobStubInitialByte)
	}

	producerFD, err := blobFile.DataFD(fr)
	if err != nil || producerFD < 0 {
		t.Fatalf("DataFD for producer = (%d, %v), want a retained descriptor", producerFD, err)
	}
	runBlobStubProducer(t, producerFD)
	if got := view[0]; got != blobStubProducerByte {
		t.Fatalf("renderer view after producer write = %#x, want %#x", got, blobStubProducerByte)
	}
	if got := runBlobStubGuestRead(t, p, as); got != uint64(blobStubProducerByte) {
		t.Fatalf("guest read after separate producer write = %#x, want %#x", got, blobStubProducerByte)
	}

	mustGemClose(t, node, fd, res.BoHandle)
	if got, want := node.dev.BlobBytes(), roundUpBlobSize(guestSize); got != want {
		t.Fatalf("BlobBytes after GEM_CLOSE with live mapping = %#x, want %#x", got, want)
	}
	if got, err := blobFile.DataFD(fr); err != nil || got < 0 {
		t.Fatalf("DataFD after GEM_CLOSE = (%d, %v), want a retained descriptor", got, err)
	}
	if got := runBlobStubGuestRead(t, p, as); got != uint64(blobStubProducerByte) {
		t.Fatalf("guest read after GEM_CLOSE = %#x, want %#x", got, blobStubProducerByte)
	}

	as.Unmap(blobStubDataVA, fr.Length())
	dataMapped = false
	opts.MappingIdentity.DecRef(node.ctx)
	mappingAlive = false
	if got, want := node.dev.BlobBytes(), roundUpBlobSize(guestSize); got != want {
		t.Fatalf("BlobBytes with page reference held = %#x, want %#x", got, want)
	}
	if got, err := blobFile.DataFD(fr); err != nil || got < 0 {
		t.Fatalf("DataFD with page reference held = (%d, %v), want a retained descriptor", got, err)
	}

	blobFile.DecRef(fr)
	pageRefAlive = false
	if got := node.dev.BlobBytes(); got != 0 {
		t.Fatalf("BlobBytes after last page reference dropped = %#x, want 0", got)
	}
	if got, err := blobFile.DataFD(fr); got != -1 || !linuxerr.Equals(linuxerr.EIO, err) {
		t.Fatalf("DataFD after last page reference dropped = (%d, %v), want (-1, EIO)", got, err)
	}
}
