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
/* Installs confinement after EGL initialization. Pass -1 for no serving socket. */
int confine_apply(int render_fd, int control_fd, char *err, size_t err_len);
/*
 * Factored Linux seccomp boundary for an already-validated descriptor set.
 *
 * drm_fds[drm_fd_count] lists the exact descriptor numbers authorized for
 * DRM-class ioctls and protected from close. control_fd, when not -1, is the
 * inherited serving socket: sendmsg is allowed only on that number and close
 * on it is denied so the slot cannot be freed and reused while the grant is
 * active. Production confine_apply enumerates the selected render node's
 * descriptors and calls this; the GPU-free selftest calls it directly with
 * prevalidated stand-in fds. Returns 0 or -1 with a message in err.
 */
struct confine_fd_policy {
	const int *drm_fds;
	size_t drm_fd_count;
	int control_fd;
};

int confine_install_fd_policy(const struct confine_fd_policy *policy,
                              char *err, size_t err_len);
#else
/* Applies Seatbelt to the initialized renderer before it reads guest requests. */
int confine_apply(const char *bundle_dir, char *err, size_t err_len);
#endif

#endif
