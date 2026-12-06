/*
Copyright 2026 scclabs.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package runcwrap

import (
	"runtime"
	"slices"
	"sync"

	specs "github.com/opencontainers/runtime-spec/specs-go"
)

const (
	errnoEPERM  uint   = 1
	errnoENOSYS uint   = 38
	cloneNewNS  uint64 = 0x00020000
	cloneNewUTS uint64 = 0x04000000
	cloneNewIPC uint64 = 0x08000000
	cloneNewUsr uint64 = 0x10000000
	cloneNewPID uint64 = 0x20000000
	cloneNewNet uint64 = 0x40000000
	cloneNewCg  uint64 = 0x02000000
)

var (
	defaultSeccompOnce     sync.Once
	defaultSeccompTemplate *specs.LinuxSeccomp
)

// DefaultRuntimeSeccomp returns a strict OCI seccomp filter applied whenever an
// inner container or BuildKit step omits seccomp (e.g. --privileged or
// --security-opt seccomp=unconfined). Normal containers keep Moby's built-in
// default seccomp profile untouched.
func DefaultRuntimeSeccomp() *specs.LinuxSeccomp {
	defaultSeccompOnce.Do(func() {
		eperm := errnoEPERM
		enosys := errnoENOSYS

		var arches []specs.Arch
		switch runtime.GOARCH {
		case "arm64":
			arches = []specs.Arch{specs.ArchAARCH64, specs.ArchARM}
		default:
			arches = []specs.Arch{specs.ArchX86_64, specs.ArchX86, specs.ArchX32}
		}

		blockedSyscalls := []string{
			"acct",
			"add_key",
			"adjtimex",
			"bpf",
			"clock_adjtime",
			"clock_settime",
			"create_module",
			"delete_module",
			"finit_module",
			"fsconfig",
			"fsmount",
			"fsopen",
			"fspick",
			"init_module",
			"io_uring_enter",
			"io_uring_register",
			"io_uring_setup",
			"ioperm",
			"iopl",
			"kcmp",
			"kexec_file_load",
			"kexec_load",
			"keyctl",
			"lookup_dcookie",
			"mount",
			"mount_setattr",
			"move_mount",
			"name_to_handle_at",
			"nfsservctl",
			"open_by_handle_at",
			"open_tree",
			"perf_event_open",
			"pidfd_getfd",
			"pivot_root",
			"process_mrelease",
			"process_vm_readv",
			"process_vm_writev",
			"ptrace",
			"quotactl",
			"quotactl_fd",
			"reboot",
			"request_key",
			"setns",
			"settimeofday",
			"stime",
			"swapoff",
			"swapon",
			"sysfs",
			"syslog",
			"umount",
			"umount2",
			"unshare",
			"uselib",
			"userfaultfd",
			"ustat",
			"vm86",
			"vm86old",
		}

		nsFlags := []uint64{
			cloneNewNS,
			cloneNewUTS,
			cloneNewIPC,
			cloneNewUsr,
			cloneNewPID,
			cloneNewNet,
			cloneNewCg,
		}
		cloneRules := make([]specs.LinuxSyscall, 0, len(nsFlags)+2)
		cloneRules = append(cloneRules,
			specs.LinuxSyscall{
				Names:    blockedSyscalls,
				Action:   specs.ActErrno,
				ErrnoRet: &eperm,
			},
			// Return ENOSYS on clone3 so glibc falls back cleanly to clone(2),
			// where namespace creation flags can be inspected by BPF.
			specs.LinuxSyscall{
				Names:    []string{"clone3"},
				Action:   specs.ActErrno,
				ErrnoRet: &enosys,
			},
		)
		for _, flag := range nsFlags {
			cloneRules = append(cloneRules, specs.LinuxSyscall{
				Names:    []string{"clone"},
				Action:   specs.ActErrno,
				ErrnoRet: &eperm,
				Args: []specs.LinuxSeccompArg{
					{
						Index:    0,
						Value:    flag,
						ValueTwo: flag,
						Op:       specs.OpMaskedEqual,
					},
				},
			})
		}

		defaultSeccompTemplate = &specs.LinuxSeccomp{
			DefaultAction: specs.ActAllow,
			Architectures: arches,
			Syscalls:      cloneRules,
		}
	})

	return &specs.LinuxSeccomp{
		DefaultAction: defaultSeccompTemplate.DefaultAction,
		Architectures: slices.Clone(defaultSeccompTemplate.Architectures),
		Syscalls:      slices.Clone(defaultSeccompTemplate.Syscalls),
	}
}
