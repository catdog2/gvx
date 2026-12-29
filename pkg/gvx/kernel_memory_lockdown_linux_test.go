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

//go:build linux

package gvx

import (
	"bytes"
	"context"
	"errors"
	"math"
	"os"
	"os/exec"
	"testing"
	"time"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/hostlockdown"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/pkg/sentry/platform/systrap"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

const kernelMemoryLockdownChildEnv = "GVX_TEST_KERNEL_MEMORY_LOCKDOWN_CHILD"

type kernelMemoryLockdownPlatform struct {
	platform.Platform
}

func (kernelMemoryLockdownPlatform) SeccompInfo() platform.SeccompInfo {
	return (*systrap.Systrap)(nil).SeccompInfo()
}

// TestKernelMemoryFileCreateRejectedAfterLinuxLockdown verifies that the
// guarded internal memory setup returns ErrLockdownActive after the production
// filter is active. Host lockdown is irreversible, so run it in a child.
func TestKernelMemoryFileCreateRejectedAfterLinuxLockdown(t *testing.T) {
	if os.Getenv(kernelMemoryLockdownChildEnv) == "1" {
		runKernelMemoryLockdownChild(t)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKernelMemoryFileCreateRejectedAfterLinuxLockdown$", "-test.v")
	cmd.Env = append(os.Environ(), kernelMemoryLockdownChildEnv+"=1", "GORACE=atexit_sleep_ms=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("confined kernel memory child failed: %v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: TestKernelMemoryFileCreateRejectedAfterLinuxLockdown")) {
		t.Fatalf("confined kernel memory child did not report PASS:\n%s", out)
	}
}

func runKernelMemoryLockdownChild(t *testing.T) {
	t.Helper()
	sb := &Sandbox{
		cfg:  Config{NetworkMode: NetModeNone},
		plat: kernelMemoryLockdownPlatform{},
	}
	if _, err := sb.applyHostLockdown(); err != nil {
		t.Fatalf("applyHostLockdown: %v", err)
	}
	if !hostlockdown.IsLockedDown() {
		t.Fatal("hostlockdown.IsLockedDown() = false after applyHostLockdown")
	}
	mf, err := createKernelMemoryFile(0, 0, false)
	if err == nil {
		if mf != nil {
			mf.Destroy()
		}
		t.Fatal("createKernelMemoryFile after host lockdown succeeded, want ErrLockdownActive")
	}
	if mf != nil {
		mf.Destroy()
		t.Fatalf("createKernelMemoryFile after host lockdown returned a memory file with error %v", err)
	}
	if !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("createKernelMemoryFile after host lockdown err = %v, want ErrLockdownActive", err)
	}
	ctx := context.Background()
	for _, disable := range []bool{false, true} {
		cfg := Config{Platform: PlatformAuto, NetworkMode: NetModeNone, DisableHostLockdown: disable}
		if got, err := New(ctx, cfg); got != nil || !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("New after host lockdown (disable=%t) = %v, %v; want ErrLockdownActive", disable, got, err)
		}
		if got, err := Restore(ctx, cfg, RestoreOptions{Dir: "/must-not-open-checkpoint"}); got != nil || !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("Restore after host lockdown (disable=%t) = %v, %v; want ErrLockdownActive", disable, got, err)
		}
	}
}

// TestSystrapFilterDeniesKernelMemoryExecutableMappings pins the systrap
// filter policy for the kernel memory verification and IMA workaround mappings.
func TestSystrapFilterDeniesKernelMemoryExecutableMappings(t *testing.T) {
	opt := config.Options{
		Platform:            kernelMemoryLockdownPlatform{}.SeccompInfo(),
		HostFS:              config.HostFSNone,
		ControllerFD:        math.MaxUint32,
		ProcSelfFD:          math.MaxUint32,
		CgoEnabled:          cgoBuild,
		OmitInstrumentation: true,
	}
	rules, denyRules := config.Rules(opt)
	rules.Merge(raceRuntimeRules())
	rules.Merge(embedderRules(Config{NetworkMode: NetModeNone}, false, false))
	if cgoBuild {
		rules.Remove(unix.SYS_CLONE3)
	}
	program := buildSyscallFilterProgram(rules, denyRules, seccomp.RuleSet{}, config.SeccompOptions(opt))
	insns, _, err := program.Build()
	if err != nil {
		t.Fatalf("seccomp Program.Build: %v", err)
	}
	compiled, err := bpf.Compile(insns, true)
	if err != nil {
		t.Fatalf("bpf.Compile: %v", err)
	}
	want := linux.SECCOMP_RET_KILL_PROCESS
	if seccompLogOnly {
		want = linux.SECCOMP_RET_LOG
	}
	arch := testAuditArch(t)
	pageSize := uint64(unix.Getpagesize())
	const fd = 3
	for _, tc := range []struct {
		name string
		prot uint64
	}{
		{name: "shared_verification", prot: unix.PROT_READ | unix.PROT_EXEC},
		{name: "shared_ima_workaround", prot: unix.PROT_EXEC},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := linux.SeccompData{
				Nr:   unix.SYS_MMAP,
				Arch: arch,
				Args: [6]uint64{0x1000, pageSize, tc.prot, unix.MAP_SHARED, fd, 0},
			}
			buf := make([]byte, data.SizeBytes())
			data.MarshalUnsafe(buf)
			got, err := bpf.Exec[bpf.NativeEndian](compiled, buf)
			if err != nil {
				t.Fatalf("bpf.Exec(SYS_MMAP): %v", err)
			}
			if linux.BPFAction(got) != want {
				t.Fatalf("SYS_MMAP prot %#x action = %#x, want %#x", tc.prot, linux.BPFAction(got), want)
			}
		})
	}
}
