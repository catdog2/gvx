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
#include "gvx_gpu_protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__x86_64__)
#define WORKER_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define WORKER_ARCH AUDIT_ARCH_AARCH64
#else
#error "unsupported Linux GPU renderer architecture"
#endif

_Static_assert(__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__, "seccomp argument byte order");

#define LOAD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define EQ(value, yes, no) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (value), (yes), (no))
#define RET(action) BPF_STMT(BPF_RET | BPF_K, (action))
#define ALLOW RET(SECCOMP_RET_ALLOW)
#define ERR(error) RET(SECCOMP_RET_ERRNO | (error))
#define ALLOW_SYS(name) EQ(SYS_##name, 0, 1), ALLOW
#define ALLOW_ARG(value) EQ((value), 0, 1), ALLOW

#define PTHREAD_FLAGS (CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | \
                       CLONE_SYSVSEM | CLONE_SETTLS | CLONE_PARENT_SETTID | CLONE_CHILD_CLEARTID)

/*
 * Install after loading Mesa, before serving guest requests. TSYNC also
 * confines threads that Mesa starts during initialization. No thread may
 * acquire another host file, create a socket, execute a program, or fork.
 */
static struct sock_filter worker_filter[] = {
	LOAD(arch),
	EQ(WORKER_ARCH, 1, 0),
	RET(SECCOMP_RET_KILL_PROCESS),
	LOAD(nr),

	ALLOW_SYS(read),
	ALLOW_SYS(write),
	ALLOW_SYS(readv),
	ALLOW_SYS(writev),
	ALLOW_SYS(close),
	ALLOW_SYS(fstat),
	ALLOW_SYS(lseek),
	ALLOW_SYS(ftruncate),
	ALLOW_SYS(memfd_create),
	ALLOW_SYS(mmap),
	ALLOW_SYS(munmap),
	ALLOW_SYS(mremap),
	ALLOW_SYS(mprotect),
	ALLOW_SYS(madvise),
	ALLOW_SYS(brk),
	ALLOW_SYS(ppoll),
#ifdef SYS_poll
	ALLOW_SYS(poll),
#endif
	ALLOW_SYS(eventfd2),
	ALLOW_SYS(futex),
	ALLOW_SYS(set_robust_list),
#ifdef SYS_rseq
	ALLOW_SYS(rseq),
#endif
	ALLOW_SYS(rt_sigaction),
	ALLOW_SYS(rt_sigprocmask),
	ALLOW_SYS(rt_sigreturn),
	ALLOW_SYS(sigaltstack),
	ALLOW_SYS(clock_gettime),
	ALLOW_SYS(clock_nanosleep),
	ALLOW_SYS(nanosleep),
	ALLOW_SYS(getrusage),
	ALLOW_SYS(getrandom),
	ALLOW_SYS(getpid),
	ALLOW_SYS(gettid),
	ALLOW_SYS(sched_getaffinity),
	ALLOW_SYS(sched_yield),
	ALLOW_SYS(exit),
	ALLOW_SYS(exit_group),

	/* The worker sends blob descriptors only on the inherited control socket. */
	EQ(SYS_sendmsg, 0, 4),
	LOAD(args[0]),
	EQ(GVX_GPU_SOCKET_FD, 0, 1),
	ALLOW,
	ERR(EPERM),

	/* Mesa uses DRM requests on the render node it opened at startup. */
	EQ(SYS_ioctl, 0, 5),
	LOAD(args[1]),
	BPF_STMT(BPF_ALU | BPF_AND | BPF_K, _IOC_TYPEMASK << _IOC_TYPESHIFT),
	EQ('d' << _IOC_TYPESHIFT, 0, 1),
	ALLOW,
	ERR(EPERM),

	EQ(SYS_fcntl, 0, 18),
	LOAD(args[1]),
	ALLOW_ARG(F_GETFD),
	ALLOW_ARG(F_SETFD),
	ALLOW_ARG(F_GETFL),
	ALLOW_ARG(F_SETFL),
	ALLOW_ARG(F_DUPFD),
	ALLOW_ARG(F_DUPFD_CLOEXEC),
	ALLOW_ARG(F_GET_SEALS),
	ALLOW_ARG(F_ADD_SEALS),
	ERR(EPERM),

#ifdef SYS_clone3
	/* glibc retries pthread_create with clone when clone3 is unavailable. */
	EQ(SYS_clone3, 0, 1),
	ERR(ENOSYS),
#endif
	EQ(SYS_clone, 0, 5),
	BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
	         offsetof(struct seccomp_data, args[0]) + sizeof(uint32_t)),
	EQ(0, 0, 3),
	LOAD(args[0]),
	EQ(PTHREAD_FLAGS, 0, 1),
	ALLOW,
	ERR(EPERM),
};

int confine_apply(const char *bundle_dir, char *err, size_t err_len)
{
	(void)bundle_dir;
	const struct rlimit zero = { 0, 0 };
	if (setrlimit(RLIMIT_CORE, &zero) != 0) {
		snprintf(err, err_len, "setrlimit(RLIMIT_CORE): %s", strerror(errno));
		return -1;
	}
	if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) != 0) {
		snprintf(err, err_len, "prctl(PR_SET_NO_NEW_PRIVS): %s", strerror(errno));
		return -1;
	}

	struct sock_fprog program = {
		.len = sizeof(worker_filter) / sizeof(worker_filter[0]),
		.filter = worker_filter,
	};
	long rc = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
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
