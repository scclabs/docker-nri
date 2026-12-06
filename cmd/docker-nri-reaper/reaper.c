#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef SYS_close_range
#define SYS_close_range 436
#endif

static int parse_pid(const char *s)
{
	long v = 0;
	if (!s || *s < '1' || *s > '9')
		return -1;
	for (; *s; s++) {
		if (*s < '0' || *s > '9')
			return -1;
		v = v * 10 + (*s - '0');
		if (v > 4194304)
			return -1;
	}
	return (int)v;
}

int main(int argc, char **argv)
{
	int target;
	int status = 0;

	/* Lock down immediately after execveat (which resets PR_SET_DUMPABLE). */
	(void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
	(void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
	(void)prctl(PR_SET_NAME, (unsigned long)"docker-ctr-shim", 0, 0, 0);

	/* Drop all inherited file descriptors so /proc/<pid>/fd is empty. */
	if (syscall(SYS_close_range, 0U, ~0U, 0U) < 0) {
		for (int fd = 0; fd < 1024; fd++)
			(void)close(fd);
	}

	if (argc < 2)
		_exit(127);

	target = parse_pid(argv[1]);
	if (target <= 0)
		_exit(127);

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
