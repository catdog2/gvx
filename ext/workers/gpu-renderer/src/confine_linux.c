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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "confine.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#if defined(__x86_64__)
#define WORKER_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define WORKER_ARCH AUDIT_ARCH_AARCH64
#else
#error "unsupported Linux GPU renderer architecture"
#endif

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "seccomp argument byte order");

#define PTHREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | \
                       CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)

/*
 * Bounds for the dynamic allowlist. Mesa/GBM/EGL retain a small number of
 * descriptors to the one selected render node; the scan and program are
 * capped so a pathological descriptor table cannot make the filter unbounded.
 */
#define CONFINE_MAX_DRM_FDS 64u
#define CONFINE_PROG_MAX 512u

/*
 * Enumerates /proc/self/fd and records every open descriptor whose fstat
 * device identity equals target_rdev: the selected render node fd and any
 * duplicates Mesa/GBM/EGL created with dup or by reopening the node.
 *
 * Identity is st_rdev only. For a character device node, st_rdev is the kernel
 * device number (DRM major 226 plus the unique render minor), and the kernel
 * dispatches DRM ioctls through the device bound to the open file description.
 * Every duplicate or reopen of the same render node shares that rdev. st_ino
 * is not required: the same device can be reached through devtmpfs,
 * /proc/self/fd, or bind mounts with different filesystem inode numbers, while
 * rdev remains the stable ioctl authorization identity.
 *
 * Returns 0 on success. Fails if /proc/self/fd cannot be enumerated or the
 * result exceeds cap. A single EBADF means a concurrent thread closed that
 * descriptor during the scan; it is skipped, and the post-install recheck in
 * confine_apply covers any retained descriptor that changed identity.
 */
static int confine_enumerate_node_fds(dev_t target_rdev, int *fds, size_t cap,
                                      size_t *out_count, char *err, size_t err_len)
{
	*out_count = 0;

	DIR *dir = opendir("/proc/self/fd");
	if (dir == NULL) {
		snprintf(err, err_len, "opendir(/proc/self/fd): %s", strerror(errno));
		return -1;
	}

	struct dirent *entry;
	while (1) {
		errno = 0;
		entry = readdir(dir);
		if (entry == NULL) {
			break;
		}

		const char *name = entry->d_name;
		if (name[0] == '.') {
			continue; /* "." and ".." */
		}

		bool numeric = true;
		for (const char *c = name; *c != '\0'; c++) {
			if (*c < '0' || *c > '9') {
				numeric = false;
				break;
			}
		}
		if (!numeric) {
			continue;
		}

		int fd = atoi(name);
		struct stat st;
		if (fstat(fd, &st) != 0) {
			if (errno == EBADF) {
				continue; /* closed by another thread during the scan */
			}
			snprintf(err, err_len, "fstat(/proc/self/fd/%s): %s",
			         name, strerror(errno));
			closedir(dir);
			return -1;
		}

		if (S_ISCHR(st.st_mode) && st.st_rdev == target_rdev) {
			if (*out_count >= cap) {
				snprintf(err, err_len,
				         "render node descriptor count exceeds bound %zu", cap);
				closedir(dir);
				return -1;
			}
			fds[(*out_count)++] = fd;
		}
	}

	if (errno != 0) {
		snprintf(err, err_len, "readdir(/proc/self/fd): %s", strerror(errno));
		closedir(dir);
		return -1;
	}

	if (closedir(dir) != 0) {
		snprintf(err, err_len, "closedir(/proc/self/fd): %s", strerror(errno));
		return -1;
	}
	return 0;
}

struct bpf_buf {
	struct sock_filter *insn;
	size_t cap;
	size_t len;
	int overflow;
};

static void bpf_emit(struct bpf_buf *b, uint16_t code, uint32_t k,
                     uint8_t jt, uint8_t jf)
{
	if (b->len >= b->cap) {
		b->overflow = 1;
		return;
	}
	b->insn[b->len].code = code;
	b->insn[b->len].jt = jt;
	b->insn[b->len].jf = jf;
	b->insn[b->len].k = k;
	b->len++;
}

static void bpf_stmt(struct bpf_buf *b, uint16_t code, uint32_t k)
{
	bpf_emit(b, code, k, 0, 0);
}

/* EQ(nr, jt=0, jf=1): a matching syscall falls through to ALLOW, a mismatch
 * skips that ALLOW and continues the dispatch chain. */
static void bpf_allow_sys(struct bpf_buf *b, int nr)
{
	bpf_emit(b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 1);
	bpf_stmt(b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
}

/*
 * Factored prevalidated fd-policy boundary. Builds the bounded dynamic
 * allowlist for the exact descriptor numbers in policy and installs it with
 * SECCOMP_SET_MODE_FILTER | TSYNC after setting NO_NEW_PRIVS. Production
 * confine_apply enumerates and fstat-validates the selected node descriptors;
 * the GPU-free selftest calls this directly with stand-in fds.
 *
 * The filter is a strict allowlist whose terminal action is EPERM. DRM-class
 * ioctls reach the kernel only on the enumerated node fds. close is denied on
 * those fds and on the pinned serving socket, while close of any other fd is
 * allowed. dup2, dup3, close_range, and plain dup have no allow rule and stay
 * on the default EPERM path; fcntl F_DUPFD may create a new descriptor number,
 * but that number is absent from the fixed DRM set and gains no ioctl grant.
 */
int confine_install_fd_policy(const struct confine_fd_policy *pol,
                              char *err, size_t err_len)
{
	if (pol == NULL || err == NULL || err_len == 0) {
		return -1;
	}

	const int *drm = pol->drm_fds;
	size_t ndrm = pol->drm_fd_count;
	int ctl = pol->control_fd;

	if ((ndrm > 0 && drm == NULL) || ndrm > CONFINE_MAX_DRM_FDS || ctl < -1) {
		snprintf(err, err_len, "invalid fd policy");
		return -1;
	}
	for (size_t i = 0; i < ndrm; i++) {
		if (drm[i] < 0) {
			snprintf(err, err_len, "invalid protected fd %d", drm[i]);
			return -1;
		}
	}

	/* Unprivileged seccomp requires NO_NEW_PRIVS; idempotent in production. */
	if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
		snprintf(err, err_len, "prctl(PR_SET_NO_NEW_PRIVS): %s", strerror(errno));
		return -1;
	}

	struct sock_filter prog[CONFINE_PROG_MAX];
	struct bpf_buf b = {
		.insn = prog,
		.cap = CONFINE_PROG_MAX,
		.len = 0,
		.overflow = 0,
	};

	/* Architecture guard. */
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, WORKER_ARCH, 1, 0);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

	/* Unconditional allowlist. close is handled per-fd below. */
	bpf_allow_sys(&b, SYS_read);
	bpf_allow_sys(&b, SYS_write);
	bpf_allow_sys(&b, SYS_readv);
	bpf_allow_sys(&b, SYS_writev);
	bpf_allow_sys(&b, SYS_fstat);
	bpf_allow_sys(&b, SYS_lseek);
	bpf_allow_sys(&b, SYS_ftruncate);
	bpf_allow_sys(&b, SYS_memfd_create);
	bpf_allow_sys(&b, SYS_mmap);
	bpf_allow_sys(&b, SYS_munmap);
	bpf_allow_sys(&b, SYS_mremap);
	bpf_allow_sys(&b, SYS_mprotect);
	bpf_allow_sys(&b, SYS_madvise);
	bpf_allow_sys(&b, SYS_brk);
	bpf_allow_sys(&b, SYS_ppoll);
#ifdef SYS_poll
	bpf_allow_sys(&b, SYS_poll);
#endif
	bpf_allow_sys(&b, SYS_eventfd2);
	bpf_allow_sys(&b, SYS_futex);
	bpf_allow_sys(&b, SYS_set_robust_list);
#ifdef SYS_rseq
	bpf_allow_sys(&b, SYS_rseq);
#endif
	bpf_allow_sys(&b, SYS_rt_sigaction);
	bpf_allow_sys(&b, SYS_rt_sigprocmask);
	bpf_allow_sys(&b, SYS_rt_sigreturn);
	bpf_allow_sys(&b, SYS_sigaltstack);
	bpf_allow_sys(&b, SYS_clock_gettime);
	bpf_allow_sys(&b, SYS_clock_nanosleep);
	bpf_allow_sys(&b, SYS_nanosleep);
	bpf_allow_sys(&b, SYS_getrusage);
	bpf_allow_sys(&b, SYS_getrandom);
	bpf_allow_sys(&b, SYS_getpid);
	bpf_allow_sys(&b, SYS_gettid);
	bpf_allow_sys(&b, SYS_sched_getaffinity);
	bpf_allow_sys(&b, SYS_sched_yield);
	bpf_allow_sys(&b, SYS_exit);
	bpf_allow_sys(&b, SYS_exit_group);

	/*
	 * close: deny on the protected DRM slots and the pinned serving socket,
	 * allow on every other descriptor. Denying close on the protected numbers
	 * keeps them assigned to their authorized file descriptions for the
	 * filter lifetime, so a slot can never be closed and reused under a
	 * standing grant.
	 */
	size_t nprotected = ndrm + (ctl >= 0 ? 1u : 0u);
	size_t close_body = 1u + 2u * nprotected + 1u; /* LOAD fd, P*(EQ,ERR), ALLOW */
	if (close_body > 255u) {
		snprintf(err, err_len, "close filter body too large: %zu", close_body);
		return -1;
	}
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_close, 0, (uint8_t)close_body);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
	for (size_t i = 0; i < ndrm; i++) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)drm[i], 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	}
	if (ctl >= 0) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)ctl, 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	}
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

	/* sendmsg: only on the pinned inherited serving socket. */
	if (ctl >= 0) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_sendmsg, 0, 4);
		bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)ctl, 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	}

	/*
	 * ioctl: a non-DRM request is always EPERM and never reaches the kernel.
	 * A DRM-class ('d') request is allowed only when its fd is one of the
	 * exact enumerated node descriptors; any other fd gets EPERM.
	 */
	size_t ioctl_body = 6u + 2u * ndrm;
	if (ioctl_body > 255u) {
		snprintf(err, err_len, "ioctl filter body too large: %zu", ioctl_body);
		return -1;
	}
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, (uint8_t)ioctl_body);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
	bpf_stmt(&b, BPF_ALU | BPF_AND | BPF_K, _IOC_TYPEMASK << _IOC_TYPESHIFT);
	/* DRM type: skip the not-DRM ERR to the fd check; otherwise fall to ERR. */
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K,
	         (uint32_t)('d' << _IOC_TYPESHIFT), 1, 0);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
	for (size_t i = 0; i < ndrm; i++) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)drm[i], 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	}
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

	/* fcntl: only the descriptor flags/seals the worker uses. */
	static const uint32_t fcntl_cmds[] = {
		F_GETFD, F_SETFD, F_GETFL, F_SETFL,
		F_DUPFD, F_DUPFD_CLOEXEC, F_GET_SEALS, F_ADD_SEALS,
	};
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_fcntl, 0, 18);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1]));
	for (size_t i = 0; i < sizeof(fcntl_cmds) / sizeof(fcntl_cmds[0]); i++) {
		bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, fcntl_cmds[i], 0, 1);
		bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	}
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

#ifdef SYS_clone3
	/* glibc retries pthread_create with clone when clone3 is unavailable. */
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS);
#endif

	/* clone: allow only the CLONE_THREAD flag set used by pthread_create. */
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 6);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS,
	         offsetof(struct seccomp_data, args[0]) + sizeof(uint32_t));
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3);
	bpf_stmt(&b, BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
	bpf_emit(&b, BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)PTHREAD_FLAGS, 0, 1);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

	/* Terminal default: any syscall not matched above is denied. */
	bpf_stmt(&b, BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

	if (b.overflow) {
		snprintf(err, err_len, "seccomp program exceeds %u instructions",
		         CONFINE_PROG_MAX);
		return -1;
	}

	struct sock_fprog program = {
		.len = (unsigned short)b.len,
		.filter = prog,
	};
	long rc = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER,
	                  SECCOMP_FILTER_FLAG_TSYNC, &program);
	if (rc < 0) {
		snprintf(err, err_len, "seccomp(TSYNC): %s", strerror(errno));
		return -1;
	}
	if (rc > 0) {
		snprintf(err, err_len, "seccomp(TSYNC): could not confine thread %ld", rc);
		return -1;
	}
	return 0;
}

/*
 * Production entry point, called after EGL/GBM and virglrenderer init and
 * before the worker reads guest requests. Identifies the selected node from
 * the validated g_drm_fd, enumerates every descriptor to that node, installs
 * the dynamic allowlist, and rechecks the retained identities under the
 * filter. A failure exits the renderer rather than serving unconfined.
 */
int confine_apply(int drm_fd, int control_fd, char *err, size_t err_len)
{
	const struct rlimit zero = { 0, 0 };
	if (setrlimit(RLIMIT_CORE, &zero) != 0) {
		snprintf(err, err_len, "setrlimit(RLIMIT_CORE): %s", strerror(errno));
		return -1;
	}
	if (prctl(PR_SET_DUMPABLE, 0L, 0L, 0L, 0L) != 0) {
		snprintf(err, err_len, "prctl(PR_SET_DUMPABLE): %s", strerror(errno));
		return -1;
	}

	struct stat control;
	if (control_fd >= 0 && (fstat(control_fd, &control) != 0 || !S_ISSOCK(control.st_mode))) {
		snprintf(err, err_len, "serving socket descriptor %d is unavailable", control_fd);
		return -1;
	}

	struct stat selected;
	if (drm_fd < 0 || fstat(drm_fd, &selected) != 0 || !S_ISCHR(selected.st_mode)) {
		snprintf(err, err_len, "selected render node fd %d is unavailable", drm_fd);
		return -1;
	}
	dev_t target_rdev = selected.st_rdev;

	int drm_fds[CONFINE_MAX_DRM_FDS];
	size_t drm_count = 0;
	if (confine_enumerate_node_fds(target_rdev, drm_fds, CONFINE_MAX_DRM_FDS,
	                              &drm_count, err, err_len) != 0) {
		return -1;
	}
	if (drm_count == 0) {
		snprintf(err, err_len,
		         "no open descriptors match selected render node rdev %llu",
		         (unsigned long long)target_rdev);
		return -1;
	}

	struct confine_fd_policy policy = {
		.drm_fds = drm_fds,
		.drm_fd_count = drm_count,
		.control_fd = control_fd,
	};
	if (confine_install_fd_policy(&policy, err, err_len) != 0) {
		return -1;
	}

	/*
	 * TSYNC has now confined every Mesa thread, and the filter denies close
	 * and dup2/dup3/close_range on the protected numbers, so the retained
	 * descriptors cannot change identity from here on. Recheck each one
	 * before reading guest requests. A mismatch means a pre-lock Mesa thread
	 * swapped a descriptor during the scan; fail closed instead of serving
	 * with a grant bound to the wrong file.
	 */
	for (size_t i = 0; i < drm_count; i++) {
		struct stat retained;
		if (fstat(drm_fds[i], &retained) != 0 ||
		    !S_ISCHR(retained.st_mode) ||
		    retained.st_rdev != target_rdev) {
			snprintf(err, err_len,
			         "render node descriptor %d changed identity after confinement",
			         drm_fds[i]);
			return -1;
		}
	}
	if (control_fd >= 0) {
		struct stat retained;
		if (fstat(control_fd, &retained) != 0 || !S_ISSOCK(retained.st_mode) ||
		    retained.st_dev != control.st_dev || retained.st_ino != control.st_ino) {
			snprintf(err, err_len, "serving socket descriptor %d changed identity after confinement", control_fd);
			return -1;
		}
	}

	return 0;
}
