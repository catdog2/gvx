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
	"testing"

	"z.gfire.dev/gvx/internal/xsys/unix"
	"z.gfire.dev/gvx/pkg/abi/linux"
	"z.gfire.dev/gvx/pkg/bpf"
	"z.gfire.dev/gvx/pkg/seccomp"
	"z.gfire.dev/gvx/pkg/sentry/platform"
	"z.gfire.dev/gvx/runsc/boot/filter/config"
)

func TestExtensionSocketSlotProtection(t *testing.T) {
	const slot = 7
	opt := config.Options{Platform: platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()}}
	rules, deny := config.Rules(opt)
	rules.Merge(extensionSeccompRules([]int{slot}))
	program := buildSyscallFilterProgram(rules, deny, seccomp.RuleSet{}, config.SeccompOptions(opt), slot)
	insns, _, err := program.Build()
	if err != nil {
		t.Fatal(err)
	}
	compiled, err := bpf.Compile(insns, true)
	if err != nil {
		t.Fatal(err)
	}

	arch := testAuditArch(t)
	denied := linux.SECCOMP_RET_ERRNO.WithReturnCode(uint16(unix.EPERM))
	for _, tc := range []struct {
		name string
		nr   int32
		args [6]uint64
		want linux.BPFAction
	}{
		{"close protected", unix.SYS_CLOSE, [6]uint64{slot}, denied},
		{"close protected int argument", unix.SYS_CLOSE, [6]uint64{1<<32 | slot}, denied},
		{"close ordinary", unix.SYS_CLOSE, [6]uint64{slot + 1}, linux.SECCOMP_RET_ALLOW},
		{"replace protected", unix.SYS_DUP3, [6]uint64{slot + 1, slot, unix.O_CLOEXEC}, denied},
		{"replace protected int argument", unix.SYS_DUP3, [6]uint64{slot + 1, 1<<32 | slot, unix.O_CLOEXEC}, denied},
		{"duplicate to ordinary", unix.SYS_DUP3, [6]uint64{slot, slot + 1, unix.O_CLOEXEC}, linux.SECCOMP_RET_ALLOW},
		{"receive protected", unix.SYS_RECVMSG, [6]uint64{slot}, linux.SECCOMP_RET_ALLOW},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := linux.SeccompData{Nr: tc.nr, Arch: arch, Args: tc.args}
			buf := make([]byte, data.SizeBytes())
			data.MarshalUnsafe(buf)
			got, err := bpf.Exec[bpf.NativeEndian](compiled, buf)
			if err != nil || linux.BPFAction(got) != tc.want {
				t.Fatalf("filter result = %#x, %v; want %#x", got, err, tc.want)
			}
		})
	}
}

func TestExtensionSeccompRulesPinRecvMsgAndForbidSendMsg(t *testing.T) {
	rules := extensionSeccompRules([]int{7, 11})
	if !rules.Has(unix.SYS_RECVMSG) {
		t.Fatal("extensionSeccompRules must allow SYS_RECVMSG for reserved FDs")
	}
	if rules.Has(unix.SYS_SENDMSG) {
		t.Fatal("extensionSeccompRules must never allow SYS_SENDMSG")
	}

	got := rules.Get(unix.SYS_RECVMSG)
	want := seccomp.Or{
		seccomp.PerArg{seccomp.EqualTo(7)},
		seccomp.PerArg{seccomp.EqualTo(11)},
	}
	if got.String() != want.String() {
		t.Fatalf("SYS_RECVMSG rule = %s, want %s", got, want)
	}
}

// extensionArgReprs collects the Repr strings of one syscall argument across
// every PerArg alternative in rules. It fails the test if the syscall has a
// rule that is neither a PerArg nor a conjunction/disjunction of PerArg.
func extensionArgReprs(t *testing.T, rules seccomp.SyscallRules, sysno uintptr, arg int) []string {
	t.Helper()
	var reprs []string
	if err := rules.ForSingleArgument(sysno, arg, func(vm seccomp.ValueMatcher) error {
		reprs = append(reprs, reprOf(vm))
		return nil
	}); err != nil {
		t.Fatalf("ForSingleArgument(syscall=%d, arg=%d): %v", sysno, arg, err)
	}
	return reprs
}

// TestExtensionSeccompRulesGetSealsGrantLifecycle verifies that the read-only
// fcntl(F_GET_SEALS) companion rule is added only when at least one valid
// RecvMsgFD grant exists, that it is pinned to the exact command and third
// argument on a non-negative descriptor, and that it never allows F_ADD_SEALS
// or SYS_SENDMSG. Negative FDs are skipped without suppressing a valid grant.
func TestExtensionSeccompRulesGetSealsGrantLifecycle(t *testing.T) {
	// No valid RecvMsgFD grant: neither the pinned recvmsg rule nor the seal
	// query may be added.
	for _, fds := range [][]int{nil, {}, {-1}, {-1, -2}} {
		rules := extensionSeccompRules(fds)
		if rules.Has(unix.SYS_RECVMSG) {
			t.Errorf("extensionSeccompRules(%v) must not allow SYS_RECVMSG without a valid FD", fds)
		}
		if rules.Has(unix.SYS_FCNTL) {
			t.Errorf("extensionSeccompRules(%v) must not allow fcntl without a valid RecvMsgFD grant", fds)
		}
	}

	// A negative entry is skipped; the valid FD still grants pinned recvmsg and
	// the read-only seal query.
	rules := extensionSeccompRules([]int{-1, 7})
	if !rules.Has(unix.SYS_RECVMSG) {
		t.Fatal("a valid RecvMsgFD must keep the pinned SYS_RECVMSG grant")
	}
	if !rules.Has(unix.SYS_FCNTL) {
		t.Fatal("at least one valid RecvMsgFD must allow fcntl(F_GET_SEALS) for received memfds")
	}
	if rules.Has(unix.SYS_SENDMSG) {
		t.Fatal("extensionSeccompRules must never allow SYS_SENDMSG")
	}

	if fds := extensionArgReprs(t, rules, unix.SYS_RECVMSG, 0); len(fds) != 1 || fds[0] != reprOf(seccomp.EqualTo(7)) {
		t.Fatalf("recvmsg pinned fds = %v, want [7]", fds)
	}

	// fcntl(fd, F_GET_SEALS, 0): non-negative descriptor, exact read-only
	// command, and the ignored third argument fixed to zero.
	if fds := extensionArgReprs(t, rules, unix.SYS_FCNTL, 0); len(fds) != 1 || fds[0] != reprOf(seccomp.NonNegativeFD{}) {
		t.Fatalf("fcntl fd matchers = %v, want [NonNegativeFD]", fds)
	}
	cmds := extensionArgReprs(t, rules, unix.SYS_FCNTL, 1)
	if len(cmds) != 1 || !containsRepr(cmds, seccomp.EqualTo(unix.F_GET_SEALS)) {
		t.Fatalf("fcntl command matchers = %v, want exactly [F_GET_SEALS]", cmds)
	}
	if containsRepr(cmds, seccomp.EqualTo(unix.F_ADD_SEALS)) {
		t.Fatalf("fcntl command matchers = %v must not allow F_ADD_SEALS", cmds)
	}
	if args := extensionArgReprs(t, rules, unix.SYS_FCNTL, 2); len(args) != 1 || args[0] != reprOf(seccomp.EqualTo(0)) {
		t.Fatalf("fcntl third-argument matchers = %v, want [0]", args)
	}
}

// TestExtensionSeccompRulesGetSealsMergesAndBuilds verifies the extension seal
// rule merges with the runsc base fcntl allowlist and the embedder fcntl rules
// into a buildable BPF program, and that the merged command set gains
// F_GET_SEALS without gaining F_ADD_SEALS.
func TestExtensionSeccompRulesGetSealsMergesAndBuilds(t *testing.T) {
	plat := platform.StaticSeccompInfo{PlatformName: "test", Filters: seccomp.NewSyscallRules()}
	opt := config.Options{Platform: plat}
	merged, deny := config.Rules(opt)
	merged.Merge(embedderRules(Config{}, false, false))
	merged.Merge(extensionSeccompRules([]int{7}))

	cmds := extensionArgReprs(t, merged, unix.SYS_FCNTL, 1)
	if !containsRepr(cmds, seccomp.EqualTo(unix.F_GET_SEALS)) {
		t.Fatalf("merged fcntl commands %v lack F_GET_SEALS", cmds)
	}
	if containsRepr(cmds, seccomp.EqualTo(unix.F_ADD_SEALS)) {
		t.Fatalf("merged fcntl commands %v must not allow F_ADD_SEALS", cmds)
	}

	program := &seccomp.Program{
		RuleSets: []seccomp.RuleSet{
			{Rules: deny},
			{Rules: merged, Action: seccomp.Allow},
			{Rules: rejectedRules(), Action: seccomp.ReturnError.Code(uint16(unix.EPERM))},
		},
		Options: config.SeccompOptions(opt),
	}
	if _, _, err := program.Build(); err != nil {
		t.Fatalf("seccomp Program.Build with extension F_GET_SEALS rule: %v", err)
	}
}
