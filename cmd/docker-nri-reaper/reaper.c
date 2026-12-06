#define _GNU_SOURCE
#include <errno.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

#define LINUX_CAP_VERSION_3 0x20080522U

struct cap_header {
	uint32_t version;
	int pid;
};

struct cap_data {
	uint32_t effective;
	uint32_t permitted;
	uint32_t inheritable;
};

/* Must match enum sync_t SYNC_CHILD_FINISH in runc nsexec.c (4-byte int). */
#define SYNC_CHILD_FINISH 0x45

static int parse_int(const char *s, int min_val, int max_val)
{
	long v = 0;
	if (!s || *s < '0' || *s > '9')
		return -1;
	for (; *s; s++) {
		if (*s < '0' || *s > '9')
			return -1;
		v = v * 10 + (*s - '0');
		if (v > max_val)
			return -1;
	}
	if (v < min_val)
		return -1;
	return (int)v;
}

static int jail_self(const char *empty_dir)
{
	struct cap_header hdr = {
		.version = LINUX_CAP_VERSION_3,
		.pid = 0,
	};
	struct cap_data data[2] = { { 0 }, { 0 } };

	if (unshare(CLONE_NEWNS | CLONE_FS) < 0)
		return -1;
	if (mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL) < 0)
		return -1;
	if (mount("tmpfs", empty_dir, "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, "size=4k,mode=0555") < 0)
		return -1;
	if (chdir(empty_dir) < 0)
		return -1;
	if (syscall(SYS_pivot_root, ".", ".") < 0)
		return -1;
	if (umount2(".", MNT_DETACH) < 0)
		return -1;
	if (mount(NULL, "/", NULL, MS_REMOUNT | MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL) < 0)
		return -1;
	if (chdir("/") < 0)
		return -1;

	for (int cap = 0; cap <= 63; cap++) {
		if (prctl(PR_CAPBSET_DROP, cap, 0, 0, 0) < 0 && errno == EINVAL)
			break;
	}
	(void)prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
	if (syscall(SYS_capset, &hdr, data) < 0)
		return -1;
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0)
		return -1;
	return 0;
}

int main(int argc, char **argv)
{
	int target;
	int syncfd = -1;
	int status = 0;
	sigset_t block_all;

	/* Re-assert non-dumpable immediately after execveat. */
	(void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	(void)prctl(PR_SET_NAME, (unsigned long)"docker-ctr-shim", 0, 0, 0);

	/* Block catchable signals so runc kill --all SIGTERM never kills reaper early. */
	sigfillset(&block_all);
	(void)sigprocmask(SIG_BLOCK, &block_all, NULL);

	if (argc < 2)
		_exit(127);

	target = parse_int(argv[1], 1, 4194304);
	if (target <= 0)
		_exit(127);

	if (argc >= 4) {
		const char *empty_dir = argv[2];
		syncfd = parse_int(argv[3], 0, 65535);
		if (!empty_dir || empty_dir[0] != '/' || syncfd < 0)
			_exit(126);
		if (jail_self(empty_dir) < 0)
			_exit(125);
		/* Close every inherited fd except syncfd before unblocking stage-0. */
		for (int fd = 0; fd < 1024; fd++) {
			if (fd != syncfd)
				(void)close(fd);
		}
		int fin = SYNC_CHILD_FINISH;
		if (write(syncfd, &fin, sizeof(fin)) != (ssize_t)sizeof(fin))
			_exit(124);
	}

	/* Drop all remaining file descriptors (including syncfd and >1023) so /proc/<pid>/fd is empty. */
	if (syscall(SYS_close_range, 0U, ~0U, 0U) < 0) {
		for (int fd = 0; fd < 1024; fd++)
			(void)close(fd);
	}

	for (;;) {
		pid_t w = wait4(target, &status, 0, NULL);
		if (w == target)
			break;
		if (w < 0 && errno == EINTR)
			continue;
		if (w < 0 && errno == ECHILD)
			_exit(0);
		_exit(127);
	}

	if (WIFEXITED(status))
		_exit(WEXITSTATUS(status));

	if (WIFSIGNALED(status)) {
		int sig = WTERMSIG(status);
		sigset_t unblock;
		struct sigaction sa;

		sigemptyset(&unblock);
		sigaddset(&unblock, sig);
		(void)sigprocmask(SIG_UNBLOCK, &unblock, NULL);

		sa.sa_handler = SIG_DFL;
		sigemptyset(&sa.sa_mask);
		sa.sa_flags = 0;
		(void)sigaction(sig, &sa, NULL);

		(void)kill(getpid(), sig);
		_exit(128 + sig);
	}

	_exit(1);
}
