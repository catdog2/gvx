/*
 * Copyright 2026 The gVisor Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef GVX_GPU_CONFINE_H
#define GVX_GPU_CONFINE_H

#include <stddef.h>

#if defined(__linux__)
#include <stdbool.h>
#include <sys/types.h>
#include <features.h>

/*
 * The Linux worker's thread-creation rule matches glibc's clone fallback.
 * Musl and other libcs use different pthread flag sets and are not verified
 * under this filter, so reject them at compile time rather than producing a
 * worker that cannot start its watchdog after confinement.
 */
#if !defined(__GLIBC__)
#error "gvx-gpu-renderer Linux worker requires glibc; other libcs are unsupported"
#endif

/* Installs confinement after EGL initialization. Pass -1 for no serving socket. */
int confine_apply(int render_fd, int control_fd, char *err, size_t err_len);

/*
 * Reads the selected render node descriptor and rejects startup when any
 * other descriptor in /proc/self/fd refers to a DRM or accel character device.
 * Used after EGL/GBM initialization; confine_apply repeats the scan before
 * and after installing the seccomp filter. Returns 0 or -1 with a message in
 * err.
 */
int confine_validate_render_node_fds(int render_fd, char *err, size_t err_len);

/*
 * Classification used by the Linux descriptor scan. DRM device nodes on major
 * 226 include primary (card), control, and render minors; accel devices use
 * major 261. The worker's one-node policy rejects every DRM/accel descriptor
 * except the selected render node. Exposed so the GPU-free selftest can cover
 * the render, primary, and accel device-number cases without a GPU.
 */
enum confine_fd_class {
	CONFINE_FD_IGNORE = 0,
	CONFINE_FD_SELECTED_NODE,
	CONFINE_FD_UNEXPECTED_DRM,
};

bool confine_rdev_is_render_node(dev_t rdev);
enum confine_fd_class confine_classify_fd(mode_t mode, dev_t rdev,
                                           dev_t target_rdev);

/*
 * Disables core dumps and dumpability for the worker. Factored so the
 * GPU-free selftest can run the production path in a child process.
 */
int confine_disable_dumps(char *err, size_t err_len);

/*
 * Factored Linux seccomp boundary for an already-validated descriptor set.
 *
 * drm_fds[drm_fd_count] lists the exact descriptor numbers authorized for
 * DRM-class ioctls and protected from close. control_fd, when not -1, is the
 * inherited serving socket: sendmsg is allowed only on that number and close
 * on it is denied so the slot cannot be freed and reused while the grant is
 * active. proc_fd_dir is the pre-opened /proc/self/fd directory descriptor:
 * getdents64 is allowed only on that exact number, and close on it is denied
 * so the slot stays pinned while the grant is active. Production confine_apply
 * enumerates the selected render node's descriptors, pins the directory, and
 * retains it until worker exit; the GPU-free selftest calls this directly with
 * prevalidated stand-in fds. Returns 0 or -1 with a message in err.
 */
struct confine_fd_policy {
	const int *drm_fds;
	size_t drm_fd_count;
	int control_fd;
	int proc_fd_dir;
};

int confine_install_fd_policy(const struct confine_fd_policy *policy,
                              char *err, size_t err_len);

/*
 * Production post-TSYNC recheck for the installed fd policy. Verifies that
 * the pinned /proc/self/fd directory still has the expected directory identity
 * (proc_dir_dev and proc_dir_ino), that every granted descriptor and the
 * control socket still have their expected identity, and that a fresh scan
 * through the pinned directory finds no unexpected DRM or accel descriptor.
 * The GPU-free selftest calls this under the installed filter with a stand-in
 * descriptor and control socket.
 */
int confine_recheck_fd_policy(const struct confine_fd_policy *policy,
                              dev_t target_rdev,
                              dev_t control_dev,
                              ino_t control_ino,
                              dev_t proc_dir_dev,
                              ino_t proc_dir_ino,
                              char *err, size_t err_len);
#else
/* Applies Seatbelt to the initialized renderer before it reads guest requests. */
int confine_apply(const char *bundle_dir, char *err, size_t err_len);
#endif

#endif
