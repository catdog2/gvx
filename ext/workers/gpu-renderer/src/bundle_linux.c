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

/*
 * Linux bundle location. The macOS worker resolves <root>/bin/gvx-gpu-renderer
 * and verifies a sibling lib directory because it dlopens a bundled Vulkan
 * driver. The Linux VirGL-only build loads the system EGL/GBM stack and has no
 * bundled driver, and confine_apply ignores its bundle_dir argument. Location
 * is therefore best-effort: resolve /proc/self/exe and fill the root/lib paths
 * when the standard bin/ layout exists, but never reject a development or
 * non-bundle layout. The renderer still requires a real DRM render node and
 * applies seccomp confinement before reading guest requests.
 */

#include "renderer.h"

#include <errno.h>
#include <libgen.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int bundle_locate(struct bundle *b)
{
	memset(b, 0, sizeof(*b));

	char raw_exe[PATH_MAX];
	ssize_t raw_len = readlink("/proc/self/exe", raw_exe, sizeof(raw_exe) - 1);
	if (raw_len < 0) {
		fprintf(stderr, "gvx-gpu-renderer: readlink(/proc/self/exe): %s\n", strerror(errno));
		return -1;
	}
	raw_exe[raw_len] = '\0';

	char exe[PATH_MAX];
	if (realpath(raw_exe, exe) == NULL) {
		/* The image can be removed after exec; the readlink path is still usable. */
		snprintf(exe, sizeof(exe), "%s", raw_exe);
	}

	char bin_copy[PATH_MAX];
	snprintf(bin_copy, sizeof(bin_copy), "%s", exe);
	const char *bin_dir = dirname(bin_copy);

	char bin_base_copy[PATH_MAX];
	snprintf(bin_base_copy, sizeof(bin_base_copy), "%s", bin_dir);
	const char *bin_base = basename(bin_base_copy);

	if (strcmp(bin_base, "bin") == 0) {
		char root_copy[PATH_MAX];
		snprintf(root_copy, sizeof(root_copy), "%s", bin_dir);
		const char *root = dirname(root_copy);

		snprintf(b->root, sizeof(b->root), "%s", root);
		snprintf(b->lib_dir, sizeof(b->lib_dir), "%s/lib", root);
	} else {
		/* Non-bundle (for example a Meson build directory); Linux confinement ignores lib_dir. */
		snprintf(b->root, sizeof(b->root), "%s", bin_dir);
		snprintf(b->lib_dir, sizeof(b->lib_dir), "%s/lib", bin_dir);
	}

	return 0;
}
