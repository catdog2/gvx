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

/*
 * Applies the host OS confinement profile and resource limits after renderer
 * initialization and before guest requests are read. On macOS bundle_dir is
 * the real path of the readable bundle directory used by the Seatbelt
 * profile. The Linux seccomp confinement ignores bundle_dir. Writes one line
 * to err and returns -1 on failure; a failure exits the renderer.
 */
int confine_apply(const char *bundle_dir, char *err, size_t err_len);

#endif
