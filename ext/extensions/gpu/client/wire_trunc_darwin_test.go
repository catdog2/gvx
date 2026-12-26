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

//go:build darwin

package gpurender

import (
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"z.gfire.dev/gvx/ext/extensions/gpu/gpuproto"
)

// This file holds wire edge cases that rely on XNU-specific descriptor
// externalization or stream arrival timing. Linux delivers SCM_RIGHTS
// coherently with the sending message and coalesces the split writes used
// here, so the same malformed arrival is not reproducible there; the shared
// wire_posix_test.go covers the portable rejection paths.

// TestExtractAndCloexecFDsRecoversTruncatedRights exercises the XNU-specific
// MSG_CTRUNC recovery: XNU can externalize descriptor numbers past the
// per-sendmsg SCM_RIGHTS cap and truncate the control buffer. Linux receives at
// most one descriptor per frame and sizes the control buffer above its own
// SCM_RIGHTS cap, so this truncated-header layout is darwin-only.
func TestExtractAndCloexecFDsRecoversTruncatedRights(t *testing.T) {
	// Open 4 descriptors without O_CLOEXEC to verify extractAndCloexecFDs
	// both extracts them from a truncated SCM_RIGHTS buffer and sets FD_CLOEXEC.
	var fds []int
	for range 4 {
		f, err := unix.Open("/dev/null", unix.O_RDONLY, 0)
		if err != nil {
			for _, openFD := range fds {
				_ = unix.Close(openFD)
			}
			t.Fatalf("open /dev/null: %v", err)
		}
		fds = append(fds, f)
	}
	defer func() {
		for _, f := range fds {
			_ = unix.Close(f)
		}
	}()

	// Build a 5-fd SCM_RIGHTS control message and truncate the last fd to mimic
	// XNU MSG_CTRUNC where cmsg_len exceeds len(oob).
	full := unix.UnixRights(fds[0], fds[1], fds[2], fds[3], fds[3])
	truncated := full[:unix.CmsgLen(4*4)]

	got, err := extractAndCloexecFDs(truncated, nil)
	if err == nil {
		t.Fatal("extractAndCloexecFDs(truncated) error = nil, want error")
	}
	if len(got) != 4 {
		t.Fatalf("recovered %d descriptors (%v), want 4", len(got), got)
	}
	for i, f := range got {
		if f != fds[i] {
			t.Fatalf("recovered[%d] = %d, want %d", i, f, fds[i])
		}
		flags, ferr := unix.FcntlInt(uintptr(f), unix.F_GETFD, 0)
		if ferr != nil {
			t.Fatalf("F_GETFD(%d): %v", f, ferr)
		}
		if flags&unix.FD_CLOEXEC == 0 {
			t.Fatalf("fd %d missing FD_CLOEXEC after recovery", f)
		}
	}
}

// TestReadRejectsDescriptorAfterHeaderByteZero sends the first header bytes
// without a descriptor and the descriptor with the remaining bytes, so the
// descriptor arrives after byte 0. On XNU the first recvmsg returns the initial
// write before the descriptor-bearing sendmsg; on Linux the stream coalesces
// the two sends and delivers the descriptor with the first read, so this
// split-send timing is darwin-only.
func TestReadRejectsDescriptorAfterHeaderByteZero(t *testing.T) {
	c, peerFD, sink, cleanup := newWireTestClient(t, 2*time.Second)
	leaks := newFDLeakCheck(t)
	leaks.trackClient(c, peerFD)

	hdr := gpuproto.AppendHeader(nil, gpuproto.Header{
		Magic:  gpuproto.Magic,
		Op:     gpuproto.OpBlobCreate,
		Flags:  gpuproto.FlagReply | gpuproto.FlagFD,
		Seq:    1,
		CtxID:  1,
		Status: gpuproto.StatusOK,
	})
	if _, err := unix.Write(peerFD, hdr[:12]); err != nil {
		cleanup()
		t.Fatalf("Write first 12 header bytes: %v", err)
	}
	sendFDs, closeSendFDs := openPassableFDs(t, 1)
	leaks.track("sent SCM_RIGHTS descriptor", sendFDs...)
	if err := unix.Sendmsg(peerFD, hdr[12:], unix.UnixRights(sendFDs...), nil, 0); err != nil {
		closeSendFDs()
		cleanup()
		t.Fatalf("Sendmsg tail header bytes with fd: %v", err)
	}
	closeSendFDs()

	err := waitRendererLost(t, sink)
	if !strings.Contains(err.Error(), "after byte 0") {
		t.Fatalf("RendererLost error = %v, want descriptor-after-byte-0 protocol error", err)
	}
	cleanup()
	leaks.assertAllClosed()
}
