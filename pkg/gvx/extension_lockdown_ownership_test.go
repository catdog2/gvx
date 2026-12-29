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

package gvx

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"z.gfire.dev/gvx/pkg/hostlockdown"
)

func resetProcessLockdownOwnershipForTest(t *testing.T) {
	t.Helper()
	procLockdownMu.Lock()
	lockdownOwnership.mu.Lock()
	prevOwner, prevApplying := lockdownOwnership.owner, lockdownOwnership.applyActive
	lockdownOwnership.owner = nil
	lockdownOwnership.applyActive = false
	lockdownOwnership.mu.Unlock()
	procLockdownMu.Unlock()
	t.Cleanup(func() {
		procLockdownMu.Lock()
		lockdownOwnership.mu.Lock()
		lockdownOwnership.owner = prevOwner
		lockdownOwnership.applyActive = prevApplying
		lockdownOwnership.mu.Unlock()
		procLockdownMu.Unlock()
	})
}

func processLockdownOwnerForTest() *Sandbox {
	lockdownOwnership.mu.Lock()
	defer lockdownOwnership.mu.Unlock()
	return lockdownOwnership.owner
}

// preOpenHelperExtension is a helper-dependent extension whose OpenPreLockdown
// signals entry and can block until released.
type preOpenHelperExtension struct {
	*conformanceExtension
	onOpen func()
}

var _ HelperSpawnExtension = (*preOpenHelperExtension)(nil)

func (*preOpenHelperExtension) NeedsHelperSpawn() bool { return true }

func (e *preOpenHelperExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	if e.onOpen != nil {
		e.onOpen()
	}
	return e.conformanceExtension.OpenPreLockdown(ctx, env)
}

// ownershipProbeExtension is a helper-dependent extension whose bound Close
// observes the process lockdown reservation while its real helper is alive.
type ownershipProbeExtension struct {
	*conformanceExtension
	sb       *Sandbox
	closeErr error
	bound    *ownershipProbeBound
}

var _ HelperSpawnExtension = (*ownershipProbeExtension)(nil)

func (*ownershipProbeExtension) NeedsHelperSpawn() bool { return true }

func (e *ownershipProbeExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	raw, err := e.conformanceExtension.OpenPreLockdown(ctx, env)
	if err != nil {
		return nil, err
	}
	e.bound = &ownershipProbeBound{conformanceBound: raw.(*conformanceBound), owner: e}
	return e.bound, nil
}

type ownershipProbeBound struct {
	*conformanceBound
	owner                  *ownershipProbeExtension
	ownedDuringClose       atomic.Bool
	helperAliveDuringClose atomic.Bool
}

func (*ownershipProbeBound) NeedsHelperSpawn() bool { return true }

func (b *ownershipProbeBound) Close(guestUnmapped bool) error {
	if b.owner != nil && b.owner.sb != nil && processLockdownOwnerForTest() == b.owner.sb {
		b.ownedDuringClose.Store(true)
	}
	if b.conformanceBound.helper != nil {
		select {
		case <-b.conformanceBound.helper.Done():
		default:
			b.helperAliveDuringClose.Store(true)
		}
	}
	_ = b.conformanceBound.Close(guestUnmapped)
	if b.owner != nil {
		return b.owner.closeErr
	}
	return nil
}

// spawnInOpenExtension is an unmarked extension that tries to spawn a helper
// from OpenPreLockdown.
type spawnInOpenExtension struct {
	name string
}

func (e *spawnInOpenExtension) Name() string                 { return e.name }
func (e *spawnInOpenExtension) Validate(ValidationEnv) error { return nil }
func (e *spawnInOpenExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	hp, err := env.SpawnHelper(ctx, HelperSpec{Name: e.name + "-helper", Path: "/bin/true"})
	if hp != nil {
		_ = hp.Close()
	}
	return nil, err
}

func TestHelperDependentExtensionReservationRejectsCompetingLockdown(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

	entered := make(chan struct{})
	release := make(chan struct{})
	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{
			name:             "gpu-like",
			needsHelperSpawn: true,
			recvMsgFDs:       []int{42},
		},
		onOpen: func() {
			close(entered)
			<-release
		},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
	}
	openErr := make(chan error, 1)
	go func() { openErr <- owner.openExtensions(context.Background()) }()
	<-entered

	if got := processLockdownOwnerForTest(); got != owner {
		t.Fatalf("processLockdownOwner = %p, want owner %p", got, owner)
	}
	if have := snapshotProcessGrantForTest(); have != nil {
		t.Fatalf("extLockdownRecvMsgFD = %v before owner lockldown, want nil", have)
	}

	// Both a plain competing sandbox and one with its own RecvMsgFD grant are
	// rejected immediately while the owner is still in OpenPreLockdown.
	competitors := []*Sandbox{
		{},
		makeTestSandboxWithExt("unrelated-fd", false, []int{99}),
	}
	for _, competitor := range competitors {
		done := make(chan error, 1)
		go func(sb *Sandbox) {
			_, err := sb.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil })
			done <- err
		}(competitor)
		select {
		case err := <-done:
			if !errors.Is(err, ErrLockdownActive) {
				t.Fatalf("competing applyHostLockdown err = %v, want ErrLockdownActive", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("competing applyHostLockdown blocked instead of returning ErrLockdownActive")
		}
	}
	if got := applyCount.Load(); got != 0 {
		t.Fatalf("competing applies installed lockdown %d times, want 0", got)
	}
	if have := snapshotProcessGrantForTest(); have != nil {
		t.Fatalf("competing apply published grants %v, want nil", have)
	}

	close(release)
	if err := <-openErr; err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != owner {
		t.Fatalf("owner reservation released before lockdown: owner = %p, want %p", got, owner)
	}

	competitor := makeTestSandboxWithExt("unrelated-after-open", false, []int{99})
	if _, err := competitor.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("competing apply after owner callback err = %v, want ErrLockdownActive", err)
	}

	if _, err := owner.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); err != nil {
		t.Fatalf("owner applyHostLockdown: %v", err)
	}
	if got := applyCount.Load(); got != 1 {
		t.Fatalf("owner apply installed lockdown %d times, want 1", got)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("owner reservation still held after successful lockdown: %p", got)
	}
	if !extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{42}}, deviceGrants{}) {
		t.Fatal("owner RecvMsgFD 42 was not recorded")
	}
	if extensionLockdownGrantSatisfied(ExtensionLockdown{RecvMsgFDs: []int{99}}, deviceGrants{}) {
		t.Fatal("unrelated competitor RecvMsgFD 99 was recorded")
	}
	if _, err := competitor.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("post-lockdown unrelated apply err = %v, want ErrLockdownActive", err)
	}
	if _, err := (&Sandbox{}).applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); err != nil {
		t.Fatalf("post-lockdown plain sandbox apply err = %v, want nil", err)
	}
	_ = owner.Close()
	_ = competitor.Close()
}

func snapshotProcessGrantForTest() map[int]struct{} {
	extLockdownMu.Lock()
	defer extLockdownMu.Unlock()
	return extLockdownRecvMsgFD
}

func TestHelperDependentExtensionRejectsWhenApplyInFlight(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	slowApply := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
		enteredOnce.Do(func() { close(entered) })
		<-release
		return baseApply(opts)
	}

	normal := &Sandbox{}
	normalDone := make(chan error, 1)
	go func() {
		_, err := normal.applyHostLockdownWith(slowApply, isLockedFn, func() error { return nil })
		normalDone <- err
	}()
	<-entered

	var opened atomic.Bool
	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-inflight"},
		onOpen:               func() { opened.Store(true) },
	}
	helperSB := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
	}
	done := make(chan error, 1)
	go func() { done <- helperSB.openExtensions(context.Background()) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("openExtensions during in-flight apply err = %v, want ErrLockdownActive", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("helper-dependent openExtensions blocked while a lockdown apply was in flight")
	}
	if opened.Load() {
		t.Fatal("OpenPreLockdown ran while a lockdown apply was in flight")
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("failed reservation left owner %p, want nil", got)
	}
	if got := applyCount.Load(); got != 0 {
		t.Fatalf("in-flight apply completed %d times before release, want 0", got)
	}

	close(release)
	if err := <-normalDone; err != nil {
		t.Fatalf("normal applyHostLockdown: %v", err)
	}
	_ = helperSB.Close()
}

func TestHelperDependentReservationRetainedThroughCloseTeardown(t *testing.T) {
	t.Run("platform_closes", func(t *testing.T) {
		testHelperDependentReservationThroughClose(t, nil)
	})
	t.Run("platform_close_fails", func(t *testing.T) {
		testHelperDependentReservationThroughClose(t, errors.New("platform close failed"))
	})
}

func testHelperDependentReservationThroughClose(t *testing.T, platErr error) {
	t.Helper()
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	closeErr := errors.New("extension close warning")
	ext := &ownershipProbeExtension{
		conformanceExtension: &conformanceExtension{
			name:             "gpu-close",
			needsHelperSpawn: true,
			spawnRealHelper:  true,
		},
		closeErr: closeErr,
	}
	sb := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
		plat:     &fakeClosePlatform{err: platErr},
	}
	ext.sb = sb
	if err := sb.openExtensions(context.Background()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	bound := ext.bound
	if bound == nil || bound.conformanceBound.helper == nil || bound.conformanceBound.helper.PID() <= 0 {
		t.Fatalf("pre-lockdown helper was not spawned: bound=%+v", bound)
	}
	t.Cleanup(func() { _ = bound.conformanceBound.helper.Close() })
	if got := processLockdownOwnerForTest(); got != sb {
		t.Fatalf("processLockdownOwner = %p, want %p", got, sb)
	}

	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()
	if _, err := (&Sandbox{}).applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("competing apply while owner unconfined err = %v, want ErrLockdownActive", err)
	}

	err := sb.Close()
	if !errors.Is(err, closeErr) || (platErr != nil && !errors.Is(err, platErr)) {
		t.Fatalf("Close err = %v, want extension error %v and platform error %v", err, closeErr, platErr)
	}
	if !bound.ownedDuringClose.Load() {
		t.Fatal("process lockdown reservation released before extension Close")
	}
	if !bound.helperAliveDuringClose.Load() {
		t.Fatal("helper process already closed before extension Close")
	}
	select {
	case <-bound.conformanceBound.helper.Done():
	default:
		t.Fatal("helper process not joined after Close")
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("reservation held after complete teardown: owner = %p", got)
	}
	if got := applyCount.Load(); got != 0 {
		t.Fatalf("competing apply ran %d times, want 0", got)
	}
	next := &Sandbox{}
	if err := next.reserveProcessLockdownOwnership(); err != nil {
		t.Fatalf("reserve after terminal Close: %v", err)
	}
	next.releaseProcessLockdownOwnership()
}

func TestHelperDependentOwnershipRetainedOnRetryableClose(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-timeout", needsHelperSpawn: true},
	}
	readyCh := make(chan struct{})
	close(readyCh)
	runDone := make(chan struct{})
	sb := &Sandbox{
		cfg:            Config{Extensions: []Extension{ext}},
		platName:       "test",
		kernelReady:    readyCh,
		runDone:        runDone,
		runStarted:     true,
		extStopTimeout: 20 * time.Millisecond,
	}
	if err := sb.openExtensions(context.Background()); err != nil {
		t.Fatalf("openExtensions: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != sb {
		t.Fatalf("processLockdownOwner = %p, want %p", got, sb)
	}

	err := sb.Close()
	if err == nil || !strings.Contains(err.Error(), "did not exit within") {
		t.Fatalf("first Close err = %v, want timeout", err)
	}
	if got := processLockdownOwnerForTest(); got != sb {
		t.Fatalf("retryable Close released reservation early: owner = %p, want %p", got, sb)
	}

	close(runDone)
	if err := sb.Close(); err != nil {
		t.Fatalf("retry Close: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("retry Close left owner %p, want nil", got)
	}
}

func TestNewHelperDependentExtensionRejectsWhileAnotherOwnerHeld(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)

	entered := make(chan struct{})
	release := make(chan struct{})
	ownerExt := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-owner", needsHelperSpawn: true},
		onOpen: func() {
			close(entered)
			<-release
		},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ownerExt}},
		platName: "test",
	}
	openErr := make(chan error, 1)
	go func() { openErr <- owner.openExtensions(context.Background()) }()
	<-entered

	var opened atomic.Bool
	otherExt := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-other", needsHelperSpawn: true},
		onOpen:               func() { opened.Store(true) },
	}
	_, err := New(context.Background(), Config{
		NetworkMode:         NetModeNone,
		DisableHostLockdown: true,
		Extensions:          []Extension{otherExt},
	})
	if !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("New with helper-dependent extension under owner err = %v, want ErrLockdownActive", err)
	}
	if opened.Load() {
		t.Fatal("New called OpenPreLockdown while another sandbox owned lockdown")
	}

	close(release)
	if err := <-openErr; err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatalf("owner.Close: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("owner.Close left owner %p, want nil", got)
	}
}

func TestHelperSpawnAdmissionBlocksUnrelatedSandbox(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)

	entered := make(chan struct{})
	release := make(chan struct{})
	ownerExt := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-owner", needsHelperSpawn: true},
		onOpen: func() {
			close(entered)
			<-release
		},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ownerExt}},
		platName: "test",
	}
	openErr := make(chan error, 1)
	go func() { openErr <- owner.openExtensions(context.Background()) }()
	<-entered

	if _, err := spawnHelperProcess(context.Background(), HelperSpec{Name: "direct", Path: "/bin/true"}); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("direct spawnHelperProcess while another owner held err = %v, want ErrLockdownActive", err)
	}
	other := &Sandbox{
		cfg:      Config{Extensions: []Extension{&spawnInOpenExtension{name: "unmarked"}}},
		platName: "test",
	}
	if _, err := spawnHelperProcessOwned(context.Background(), other, HelperSpec{Name: "owned", Path: "/bin/true"}); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("spawnHelperProcessOwned for unrelated sandbox err = %v, want ErrLockdownActive", err)
	}
	if err := other.openExtensions(context.Background()); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("unmarked extension spawn during reservation err = %v, want ErrLockdownActive", err)
	}
	other.mu.Lock()
	helpers := len(other.extHelpers)
	other.mu.Unlock()
	if helpers != 0 {
		t.Fatalf("unrelated sandbox recorded %d helpers, want 0", helpers)
	}

	close(release)
	if err := <-openErr; err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}
	_ = owner.Close()
	_ = other.Close()
}

func TestOwnerApplyBlocksCompetingApplyWithoutWaiting(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	baseApply, isLockedFn, _, applyCount := newFakeProcessLockdown()

	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-apply", needsHelperSpawn: true},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
	}
	if err := owner.openExtensions(context.Background()); err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var enteredOnce sync.Once
	slowApply := func(opts hostlockdown.Options) (hostlockdown.Status, error) {
		enteredOnce.Do(func() { close(entered) })
		<-release
		return baseApply(opts)
	}
	ownerDone := make(chan error, 1)
	go func() {
		_, err := owner.applyHostLockdownWith(slowApply, isLockedFn, func() error { return nil })
		ownerDone <- err
	}()
	<-entered

	competitor := &Sandbox{}
	competitorDone := make(chan error, 1)
	go func() {
		_, err := competitor.applyHostLockdownWith(baseApply, isLockedFn, func() error { return nil })
		competitorDone <- err
	}()
	select {
	case err := <-competitorDone:
		if !errors.Is(err, ErrLockdownActive) {
			t.Fatalf("competing apply during owner apply err = %v, want ErrLockdownActive", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("competing apply waited for owner apply instead of returning ErrLockdownActive")
	}
	close(release)
	if err := <-ownerDone; err != nil {
		t.Fatalf("owner applyHostLockdown: %v", err)
	}
	if got := applyCount.Load(); got != 1 {
		t.Fatalf("lockdown install count = %d, want 1", got)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("owner reservation held after apply: %p", got)
	}
	_ = owner.Close()
}

func TestHelperDependentOwnershipRetainedAfterApplyFailure(t *testing.T) {
	resetProcessExtensionLockdownForTest(t)
	resetProcessLockdownOwnershipForTest(t)
	failErr := errors.New("probe failed")
	failingApply := func(hostlockdown.Options) (hostlockdown.Status, error) {
		return hostlockdown.Status{}, failErr
	}
	ext := &preOpenHelperExtension{
		conformanceExtension: &conformanceExtension{name: "gpu-fail", needsHelperSpawn: true},
	}
	owner := &Sandbox{
		cfg:      Config{Extensions: []Extension{ext}},
		platName: "test",
	}
	if err := owner.openExtensions(context.Background()); err != nil {
		t.Fatalf("owner openExtensions: %v", err)
	}
	if _, err := owner.applyHostLockdownWith(failingApply, func() bool { return false }, func() error { return nil }); !errors.Is(err, failErr) {
		t.Fatalf("owner failing apply err = %v, want %v", err, failErr)
	}
	if got := processLockdownOwnerForTest(); got != owner {
		t.Fatalf("failed owner apply released reservation: owner = %p, want %p", got, owner)
	}
	if _, err := (&Sandbox{}).applyHostLockdownWith(failingApply, func() bool { return false }, func() error { return nil }); !errors.Is(err, ErrLockdownActive) {
		t.Fatalf("competing apply after owner failure err = %v, want ErrLockdownActive", err)
	}
	if err := owner.Close(); err != nil {
		t.Fatalf("owner.Close: %v", err)
	}
	if got := processLockdownOwnerForTest(); got != nil {
		t.Fatalf("owner.Close left reservation %p, want nil", got)
	}
}
