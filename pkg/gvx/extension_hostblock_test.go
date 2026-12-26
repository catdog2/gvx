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
	"sync"
	"testing"
)

// capturingHostBlockExtension records the PreLockdownEnv that openExtensions
// passes to OpenPreLockdown while reusing the no-op conformance bound
// extension. It lets the runner test observe the resolved host block size
// without spawning a helper or applying lockdown.
type capturingHostBlockExtension struct {
	*conformanceExtension
	capMu   sync.Mutex
	lastEnv PreLockdownEnv
	gotEnv  bool
}

func (e *capturingHostBlockExtension) OpenPreLockdown(ctx context.Context, env PreLockdownEnv) (BoundExtension, error) {
	e.capMu.Lock()
	e.lastEnv = env
	e.gotEnv = true
	e.capMu.Unlock()
	return e.conformanceExtension.OpenPreLockdown(ctx, env)
}

func (e *capturingHostBlockExtension) snapshot() (PreLockdownEnv, bool) {
	e.capMu.Lock()
	defer e.capMu.Unlock()
	return e.lastEnv, e.gotEnv
}

// TestOpenExtensionsResolvedHostBlockSize verifies that openExtensions
// populates PreLockdownEnv.HostBlockSize from the actual resolved backend via
// platform.HostBlockPlatform. A systrap backend with active sub-block
// translation reports its block size; a backend without the optional interface
// (such as kvm) reports zero.
func TestOpenExtensionsResolvedHostBlockSize(t *testing.T) {
	ctx := context.Background()

	t.Run("systrap host block platform reports its size", func(t *testing.T) {
		ext := &capturingHostBlockExtension{conformanceExtension: &conformanceExtension{name: "capture"}}
		sb := &Sandbox{
			cfg:      Config{Extensions: []Extension{ext}},
			plat:     fakeHostBlockPlatform{blockSize: 0x4000},
			platName: "systrap",
		}
		if err := sb.openExtensions(ctx); err != nil {
			t.Fatalf("openExtensions: %v", err)
		}
		env, called := ext.snapshot()
		if !called {
			t.Fatal("OpenPreLockdown was not called")
		}
		if env.PlatformName != "systrap" {
			t.Fatalf("PreLockdownEnv.PlatformName = %q, want systrap", env.PlatformName)
		}
		if got := env.HostBlockSize; got != 0x4000 {
			t.Fatalf("PreLockdownEnv.HostBlockSize = %#x, want 0x4000 from the resolved systrap backend", got)
		}
	})

	t.Run("backend without sub-block translation reports zero", func(t *testing.T) {
		ext := &capturingHostBlockExtension{conformanceExtension: &conformanceExtension{name: "capture"}}
		sb := &Sandbox{
			cfg:      Config{Extensions: []Extension{ext}},
			plat:     fakeDefaultPlatform{},
			platName: "kvm",
		}
		if err := sb.openExtensions(ctx); err != nil {
			t.Fatalf("openExtensions: %v", err)
		}
		env, called := ext.snapshot()
		if !called {
			t.Fatal("OpenPreLockdown was not called")
		}
		if got := env.HostBlockSize; got != 0 {
			t.Fatalf("PreLockdownEnv.HostBlockSize = %#x, want 0 for a backend without sub-block translation", got)
		}
	})
}
