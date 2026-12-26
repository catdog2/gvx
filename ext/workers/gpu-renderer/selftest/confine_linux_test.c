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
 * Standalone Linux seccomp selftest for src/confine_linux.c. Compiled directly
 * against the unmodified src/confine_linux.c; no renderer/virgl/vulkan stubs:
 *
 *   gcc -std=c11 -O2 -Wall -Wextra -Wshadow -Wstrict-prototypes \
 *       -Wmissing-prototypes -Wformat=2 -Iext/workers/gpu-renderer \
 *       ext/workers/gpu-renderer/src/confine_linux.c \
 *       ext/workers/gpu-renderer/selftest/confine_linux_test.c \
 *       -o confine_linux_test -lpthread && ./confine_linux_test
 *
 * Runs unprivileged: confine_install_fd_policy() sets PR_SET_NO_NEW_PRIVS and
 * installs the real dynamic worker filter with TSYNC for an explicit
 * prevalidated fd set. Denied calls return EPERM/EACCES (not kill), so the test
 * continues. The inherited control socket is fixed at GVX_GPU_SOCKET_FD.
 */

#define _GNU_SOURCE

#include "src/confine.h"
#include "gvx_gpu_protocol.h"

#include <drm/drm.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_failures;

/* Prints one PASS/FAIL result line and counts failures. */
static void check(const char *name, bool ok)
{
	printf("%s %s\n", ok ? "PASS" : "FAIL", name);
	if (!ok)
		g_failures++;
}

/* A denied probe returns -1 with EPERM/EACCES; anything else is a failure. */
static void check_denied(const char *name, long rc, int err)
{
	if (rc < 0 && (err == EPERM || err == EACCES)) {
		printf("PASS %s\n", name);
		return;
	}
	g_failures++;
	printf("FAIL %s: rc=%ld errno=%d (%s)\n", name, rc, err, strerror(err));
}

/* Reads/writes exactly len bytes, retrying EINTR. Returns 0 on success. */
static int io_all(int fd, void *buf, size_t len, bool writing)
{
	size_t off = 0;
	while (off < len) {
		ssize_t n = writing ? write(fd, (const char *)buf + off, len - off)
		                    : read(fd, (char *)buf + off, len - off);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -1;
		off += (size_t)n;
	}
	return 0;
}

/*
 * Move a socketpair worker end to the fixed inherited fd GVX_GPU_SOCKET_FD.
 * Both ends are duplicated to high fds first so dup2 onto 3 cannot close one
 * of the pair. The peer end is returned in *peer_fd.
 */
static int setup_control_socket(int *peer_fd)
{
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
		return -1;

	int w = fcntl(sv[0], F_DUPFD_CLOEXEC, 16);
	int p = fcntl(sv[1], F_DUPFD_CLOEXEC, 16);
	int saved = errno;
	close(sv[0]);
	close(sv[1]);
	if (w < 0 || p < 0)
		goto fail;

	if (dup2(w, GVX_GPU_SOCKET_FD) < 0) {
		saved = errno;
		goto fail;
	}
	close(w);
	*peer_fd = p;
	return GVX_GPU_SOCKET_FD;

fail:
	if (w >= 0)
		close(w);
	if (p >= 0)
		close(p);
	errno = saved;
	return -1;
}

/* go_fd: main->thread release; result_fd: thread->main open result. */
struct pre_args { int go_fd; int result_fd; };
struct pre_result { int open_rc; int open_errno; };

/* Blocks until released after the filter installs, then open()s; TSYNC denies it. */
static void *preexisting_thread(void *arg)
{
	const struct pre_args *a = arg;
	char b;
	while (read(a->go_fd, &b, 1) < 0 && errno == EINTR) {
	}

	int fd = open("/etc/passwd", O_RDONLY);
	int err = errno;
	if (fd >= 0)
		close(fd);

	struct pre_result res = { fd, err };
	(void)io_all(a->result_fd, &res, sizeof(res), true);
	return NULL;
}

/* Started after confinement; proves clone(CLONE_THREAD|...) is allowed. */
static void *post_lock_thread(void *arg)
{
	char token = 'T';
	(void)io_all(*(int *)arg, &token, 1, true);
	return NULL;
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);

	int peer_fd = -1;
	if (setup_control_socket(&peer_fd) < 0) {
		printf("FATAL control socket: %s\n", strerror(errno));
		return 1;
	}

	int go_pipe[2], res_pipe[2], new_pipe[2];
	if (pipe(go_pipe) != 0 || pipe(res_pipe) != 0 || pipe(new_pipe) != 0) {
		printf("FATAL pipe: %s\n", strerror(errno));
		return 1;
	}

	/*
	 * GPU-free prevalidated fds. Both open the same non-DRM file, so the
	 * contrast below proves the grant is bound to the exact descriptor
	 * number rather than the underlying file. They must exist before the
	 * filter installs because open() is denied afterward.
	 */
	int drm_standin = open("/dev/null", O_RDWR);
	int normal_fd = open("/dev/null", O_RDWR);
	if (drm_standin < 0 || normal_fd < 0) {
		printf("FATAL open standin: %s\n", strerror(errno));
		return 1;
	}

	/* A pthread that already exists when the TSYNC filter is installed. */
	struct pre_args pre = { go_pipe[0], res_pipe[1] };
	pthread_t pre_tid;
	int prc = pthread_create(&pre_tid, NULL, preexisting_thread, &pre);
	if (prc != 0) {
		printf("FATAL pthread_create: %s\n", strerror(prc));
		return 1;
	}

	/*
	 * Install the real dynamic worker filter through the factored
	 * prevalidated boundary, synchronizing every thread. drm_standin is the
	 * sole authorized DRM node descriptor; fd 3 is the pinned serving socket.
	 */
	int drm_fds[1] = { drm_standin };
	struct confine_fd_policy policy = {
		.drm_fds = drm_fds,
		.drm_fd_count = 1,
		.control_fd = GVX_GPU_SOCKET_FD,
	};
	char err[256] = {0};
	if (confine_install_fd_policy(&policy, err, sizeof(err)) != 0) {
		printf("FATAL confine_install_fd_policy: %s\n",
		       err[0] != '\0' ? err : "unknown error");
		return 1;
	}

	/* TSYNC must have confined the pre-existing pthread. */
	(void)io_all(go_pipe[1], "g", 1, true);
	struct pre_result tres;
	if (io_all(res_pipe[0], &tres, sizeof(tres), false) != 0)
		check("tsync-existing-pthread-open-denied", false); /* no result */
	else
		check_denied("tsync-existing-pthread-open-denied", tres.open_rc, tres.open_errno);
	pthread_join(pre_tid, NULL);

	/* Host open() and socket() are denied from the confined main thread. */
	errno = 0;
	int host_fd = open("/etc/passwd", O_RDONLY);
	int host_err = errno;
	if (host_fd >= 0)
		close(host_fd);
	check_denied("deny-host-open", host_fd, host_err);

	errno = 0;
	int sock_fd = socket(AF_INET, SOCK_STREAM, 0);
	int sock_err = errno;
	if (sock_fd >= 0)
		close(sock_fd);
	check_denied("deny-socket", sock_fd, sock_err);

	/* fork uses clone with SIGCHLD flags (!= PTHREAD_FLAGS) -> EPERM. The child
	 * branch means fork was allowed; _exit at once. wait4 is filtered, so the
	 * best-effort WNOHANG reap is ignored. */
	errno = 0;
	pid_t pid = fork();
	int fork_err = errno;
	if (pid == 0)
		_exit(0);
	if (pid > 0) {
		(void)waitpid(pid, NULL, WNOHANG);
		check("deny-fork", false); /* fork unexpectedly succeeded */
	} else {
		check_denied("deny-fork", pid, fork_err);
	}

	/* execl only returns on failure; /usr/bin/false exits nonzero if allowed. */
	errno = 0;
	int exec_rc = execl("/usr/bin/false", "false", (char *)NULL);
	check_denied("deny-exec", exec_rc, errno);

	/* Post-lock pthread_create must run: clone3 is forced ENOSYS and clone is
	 * allowed only for PTHREAD_FLAGS, so glibc's CLONE_THREAD fallback works. */
	pthread_t new_tid;
	int nrc = pthread_create(&new_tid, NULL, post_lock_thread, &new_pipe[1]);
	if (nrc != 0) {
		check("allow-new-pthread", false);
	} else {
		char token = 0;
		bool ran = io_all(new_pipe[0], &token, 1, false) == 0 && token == 'T';
		check("allow-new-pthread", ran);
		(void)pthread_join(new_tid, NULL);
	}

	/* memfd_create, ordinary I/O, and the worker shrink-seal path are allowed. */
	int mfd = memfd_create("gvx-confine-test", MFD_ALLOW_SEALING);
	if (mfd < 0) {
		check("allow-memfd-create-io", false);
	} else {
		char out[] = "memfd-ok";
		char in[sizeof out] = {0};
		bool ok = ftruncate(mfd, 4096) == 0 &&
		          io_all(mfd, out, sizeof out - 1, true) == 0 &&
		          lseek(mfd, 0, SEEK_SET) >= 0 &&
		          io_all(mfd, in, sizeof out - 1, false) == 0 &&
		          memcmp(in, out, sizeof out - 1) == 0 &&
		          fcntl(mfd, F_GETFD) >= 0 &&
		          fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK) == 0 &&
		          fcntl(mfd, F_GET_SEALS) >= 0;
		close(mfd);
		check("allow-memfd-create-io", ok);
	}

	/* sendmsg on the inherited control fd (3) is allowed and reaches the peer. */
	char out_byte = 'X';
	struct iovec iov = { &out_byte, 1 };
	struct msghdr msg = {0};
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	errno = 0;
	ssize_t sent = sendmsg(GVX_GPU_SOCKET_FD, &msg, 0);
	check("allow-sendmsg-control-fd", sent == 1);

	char in_byte = 0;
	bool got = io_all(peer_fd, &in_byte, 1, false) == 0 && in_byte == 'X';
	check("control-socket-peer-receives", got);

	/* sendmsg on any other fd is rejected with EPERM. */
	errno = 0;
	ssize_t sent_other = sendmsg(peer_fd, &msg, 0);
	check_denied("deny-sendmsg-noncontrol-fd", sent_other, errno);

	/* --- design-1-2: exact DRM fd scoping and close pinning --- */

	/*
	 * A DRM-class ioctl on the designated protected fd passes the filter and
	 * reaches the kernel. The stand-in is not a DRM device, so the kernel
	 * answers ENOTTY rather than seccomp EPERM.
	 */
	struct drm_version ver;
	memset(&ver, 0, sizeof(ver));
	errno = 0;
	int io_designated = ioctl(drm_standin, DRM_IOCTL_VERSION, &ver);
	check("drm-ioctl-designated-fd-enotty",
	      io_designated < 0 && errno == ENOTTY);

	/*
	 * The identical DRM request on an unrelated, unlisted descriptor is
	 * stopped by the filter with EPERM and never reaches the kernel.
	 */
	errno = 0;
	int io_unrelated = ioctl(normal_fd, DRM_IOCTL_VERSION, &ver);
	check_denied("drm-ioctl-unrelated-fd-eperm", io_unrelated, errno);

	/* close() on a protected descriptor is denied with EPERM. */
	errno = 0;
	int close_protected = close(drm_standin);
	check_denied("deny-close-protected-drm-fd", close_protected, errno);

	/* The denied close did not release the slot: the fd is still open. */
	errno = 0;
	int io_retained = ioctl(drm_standin, DRM_IOCTL_VERSION, &ver);
	check("protected-fd-retained-after-denied-close",
	      io_retained < 0 && errno == ENOTTY);

	/* close() on an ordinary unprotected descriptor is allowed. */
	errno = 0;
	int close_normal = close(normal_fd);
	check("allow-close-normal-fd", close_normal == 0);

	/*
	 * The serving socket slot 3 is pinned: close(3) is denied so the number
	 * cannot be freed and reused while the sendmsg grant is bound to it.
	 */
	errno = 0;
	int close_control = close(GVX_GPU_SOCKET_FD);
	check_denied("deny-close-control-socket-pinned", close_control, errno);

	close(go_pipe[0]); close(go_pipe[1]);
	close(res_pipe[0]); close(res_pipe[1]);
	close(new_pipe[0]); close(new_pipe[1]);
	close(peer_fd);
	close(GVX_GPU_SOCKET_FD);

	printf("selftest: %s\n", g_failures ? "FAIL" : "PASS");
	return g_failures ? 1 : 0;
}
