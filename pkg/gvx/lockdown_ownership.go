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
	"fmt"
	"sync"

	"z.gfire.dev/gvx/pkg/hostlockdown"
)

// lockdownOwnership reserves process lockdown ownership for a Sandbox that
// starts a helper-dependent extension. owner is non-nil from reservation until
// the owner's applyHostLockdown succeeds or its Close finishes teardown.
// applyActive is true while a Sandbox holds procLockdownMu to run
// applyHostLockdown. Lock order is procLockdownMu before lockdownOwnershipMu.
//
// A competing Sandbox receives ErrLockdownActive immediately instead of
// waiting for the owner's callback or apply. A helper spawn likewise checks
// this state under procLockdownMu.RLock, so no helper can start while another
// Sandbox is applying lockdown and no competing apply can start after a
// reservation.
var lockdownOwnership struct {
	mu          sync.Mutex
	owner       *Sandbox
	applyActive bool
}

func extensionNeedsHelperSpawn(ext Extension) bool {
	if ext == nil {
		return false
	}
	h, ok := ext.(HelperSpawnExtension)
	return ok && h.NeedsHelperSpawn()
}

func extensionsNeedHelperSpawn(exts []Extension) bool {
	for _, ext := range exts {
		if extensionNeedsHelperSpawn(ext) {
			return true
		}
	}
	return false
}

func lockdownOwnershipError(reason string) error {
	return fmt.Errorf("gvx: %s: %w", reason, ErrLockdownActive)
}

// reserveProcessLockdownOwnership records s as the exclusive owner of process
// lockdown for helper-dependent extension startup. It rejects another owner,
// an in-flight apply, or an already locked process with ErrLockdownActive.
func (s *Sandbox) reserveProcessLockdownOwnership() error {
	// Reject promptly without waiting for an apply that may hold
	// procLockdownMu. The second check below runs under procLockdownMu.Lock.
	lockdownOwnership.mu.Lock()
	if lockdownOwnership.owner == s {
		locked := hostlockdown.IsLockedDown()
		lockdownOwnership.mu.Unlock()
		if locked {
			return lockdownOwnershipError("helper-dependent extension cannot start after process lockdown")
		}
		return nil
	}
	if lockdownOwnership.owner != nil {
		lockdownOwnership.mu.Unlock()
		return lockdownOwnershipError("helper-dependent extension requires process lockdown ownership held by another sandbox")
	}
	if lockdownOwnership.applyActive || hostlockdown.IsLockedDown() {
		lockdownOwnership.mu.Unlock()
		return lockdownOwnershipError("helper-dependent extension cannot start under process lockdown")
	}
	lockdownOwnership.mu.Unlock()

	// Serialize with helper spawns and applies: owner is set only after every
	// in-flight helper spawn has finished, and a later helper spawn or apply
	// observes the owner.
	procLockdownMu.Lock()
	defer procLockdownMu.Unlock()
	lockdownOwnership.mu.Lock()
	defer lockdownOwnership.mu.Unlock()
	if lockdownOwnership.owner == s {
		if hostlockdown.IsLockedDown() {
			return lockdownOwnershipError("helper-dependent extension cannot start after process lockdown")
		}
		return nil
	}
	if lockdownOwnership.owner != nil {
		return lockdownOwnershipError("helper-dependent extension requires process lockdown ownership held by another sandbox")
	}
	if lockdownOwnership.applyActive || hostlockdown.IsLockedDown() {
		return lockdownOwnershipError("helper-dependent extension cannot start under process lockdown")
	}
	lockdownOwnership.owner = s
	return nil
}

// rejectCompetingProcessLockdownOwner reports ErrLockdownActive without
// waiting when another Sandbox owns the process lockdown reservation.
func rejectCompetingProcessLockdownOwner(s *Sandbox) error {
	lockdownOwnership.mu.Lock()
	defer lockdownOwnership.mu.Unlock()
	if owner := lockdownOwnership.owner; owner != nil && owner != s {
		return lockdownOwnershipError("process lockdown is reserved by another sandbox")
	}
	return nil
}

// beginProcessLockdownApply admits s to apply host lockdown. The caller holds
// procLockdownMu.Lock.
func beginProcessLockdownApply(s *Sandbox) error {
	lockdownOwnership.mu.Lock()
	defer lockdownOwnership.mu.Unlock()
	if owner := lockdownOwnership.owner; owner != nil && owner != s {
		return lockdownOwnershipError("process lockdown is reserved by another sandbox")
	}
	if lockdownOwnership.applyActive {
		return lockdownOwnershipError("process lockdown apply is already in progress")
	}
	lockdownOwnership.applyActive = true
	return nil
}

// endProcessLockdownApply clears the in-flight apply mark. The caller releases
// procLockdownMu.Lock after this call.
func endProcessLockdownApply() {
	lockdownOwnership.mu.Lock()
	lockdownOwnership.applyActive = false
	lockdownOwnership.mu.Unlock()
}

// releaseProcessLockdownOwnership clears the reservation if s still owns it.
// Callers invoke it only after the owner's lockdown succeeded or its full
// extension and helper teardown completed and joined resources are inert.
func (s *Sandbox) releaseProcessLockdownOwnership() {
	lockdownOwnership.mu.Lock()
	if lockdownOwnership.owner == s {
		lockdownOwnership.owner = nil
	}
	lockdownOwnership.mu.Unlock()
}

// admitProcessHelperSpawn checks that s may start a helper process while
// procLockdownMu.RLock is held. A nil s is a direct package-level call.
func admitProcessHelperSpawn(s *Sandbox) error {
	lockdownOwnership.mu.Lock()
	defer lockdownOwnership.mu.Unlock()
	if owner := lockdownOwnership.owner; owner != nil && owner != s {
		return lockdownOwnershipError("helper spawn requires process lockdown ownership held by another sandbox")
	}
	if lockdownOwnership.applyActive {
		return lockdownOwnershipError("helper spawn cannot run during process lockdown apply")
	}
	return nil
}
