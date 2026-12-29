// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package connector

import (
	"fmt"
	"sort"
	"syscall"
	"unsafe"
)

// Landlock decides which files a connector can open. This filter closes what
// Landlock does not look at: making connections, reaching into other
// processes, changing the mode or owner of a file by its name, leaving the
// process group, and leaving something in the kernel for a later call to
// find. Each refused call fails with "operation not permitted".

// closed lists the system calls no connector may make. Some exist on only
// one kind of processor; sysnum has the numbers of those that exist on this one.
var closed = []string{
	// The network, and sockets other programs listen on. The broker's own
	// control socket is one of those.
	"socket", "connect", "bind", "listen", "accept", "accept4",
	// These do the work of other system calls without making them.
	"io_uring_setup", "io_uring_enter", "io_uring_register",
	// Other processes.
	"ptrace", "process_vm_readv", "process_vm_writev", "process_madvise", "process_mrelease", "kcmp", "pidfd_getfd",
	"move_pages", "migrate_pages", "tkill", "perf_event_open",
	// Leaving the process group, which is how a call is ended.
	"setsid", "setpgid",
	// Files by name. Landlock lets these through.
	"chmod", "fchmodat", "fchmodat2", "chown", "lchown", "fchownat", "setxattr", "lsetxattr", "removexattr", "lremovexattr",
	"utime", "utimes", "futimesat", "inotify_add_watch", "fanotify_init", "fanotify_mark", "name_to_handle_at", "open_by_handle_at",
	// Things that stay in the kernel after the process that made them is gone.
	"add_key", "request_key", "keyctl", "shmget", "shmat", "shmctl", "semget", "semop", "semtimedop", "semctl",
	"msgget", "msgsnd", "msgrcv", "msgctl", "mq_open", "mq_unlink",
	// Mounts and namespaces.
	"unshare", "setns", "mount", "umount2", "pivot_root", "chroot", "fsopen", "fsconfig", "fsmount", "fspick", "move_mount",
	"open_tree", "mount_setattr",
	// The kernel and the machine. Most of these take a privilege the
	// connector does not have. They are also where kernel bugs tend to be.
	"bpf", "userfaultfd", "lookup_dcookie", "init_module", "finit_module", "delete_module", "create_module", "kexec_load",
	"kexec_file_load", "reboot", "swapon", "swapoff", "acct", "quotactl", "quotactl_fd", "sethostname", "setdomainname",
	"settimeofday", "clock_settime", "clock_adjtime", "adjtimex", "iopl", "ioperm", "modify_ldt", "syslog", "vhangup",
	"nfsservctl", "uselib", "sysfs", "_sysctl",
}

// newest is the last system call this list was drawn up against (mseal). A
// newer kernel may have calls that belong on the list. Until someone has
// looked, they are answered as an older kernel would: there is no such call.
const newest = 462

// The parts of the kernel's filter language used here.
const (
	bpfLoad   = 0x20 // load a word of the call's description
	bpfAnd    = 0x54
	bpfEqual  = 0x15
	bpfAbove  = 0x25
	bpfAnyBit = 0x45
	bpfReturn = 0x06

	retKill  = 0x80000000
	retErrno = 0x00050000
	retAllow = 0x7fff0000

	atNumber = 0
	atArch   = 4
)

type step struct {
	code   uint16
	jt, jf uint8
	k      uint32
}

// low and high are where the two halves of an argument are.
func low(arg int) uint32  { return uint32(16 + 8*arg) }
func high(arg int) uint32 { return low(arg) + 4 }

func filter() []step {
	give := func(v uint32) step { return step{bpfReturn, 0, 0, v} }
	refuse := func(e syscall.Errno) step { return give(retErrno | uint32(e)) }
	allow := give(retAllow)

	prog := []step{
		{bpfLoad, 0, 0, atArch},
		{bpfEqual, 1, 0, auditArch},
		give(retKill), // another processor's numbering, where the list would mean something else
		{bpfLoad, 0, 0, atNumber},
		{bpfAbove, 0, 1, newest},
		refuse(syscall.ENOSYS),
	}
	on := func(name string, then ...step) {
		if nr, ok := sysnum[name]; ok {
			prog = append(prog, step{bpfEqual, 0, uint8(len(then)), nr})
			prog = append(prog, then...)
		}
	}
	names := append([]string(nil), closed...)
	sort.Strings(names)
	for _, name := range names {
		on(name, refuse(syscall.EPERM))
	}

	// A new-style clone hides its options where a filter cannot see them.
	// Without it, programs use the old one, whose options are checked: a new
	// process or thread is fine, a new namespace is not.
	on("clone3", refuse(syscall.ENOSYS))
	const namespaces = 0x7e020000
	on("clone", step{bpfLoad, 0, 0, low(0)}, step{bpfAnyBit, 0, 1, namespaces}, refuse(syscall.EPERM), allow)

	// A connected pair is fine for talking to one's own children. A pair of
	// datagram sockets is not: either end can still write to any other
	// program's socket.
	on("socketpair", step{bpfLoad, 0, 0, low(0)}, step{bpfEqual, 0, 4, syscall.AF_UNIX},
		step{bpfLoad, 0, 0, low(1)}, step{bpfAnd, 0, 0, 0xf}, step{bpfEqual, 2, 0, syscall.SOCK_STREAM}, step{bpfEqual, 1, 0, syscall.SOCK_SEQPACKET},
		refuse(syscall.EPERM), allow)

	// With this flag, sending can also disconnect a socket and connect it to
	// somewhere else.
	const fastOpen = 0x20000000
	for name, flags := range map[string]int{"sendto": 3, "sendmsg": 2, "sendmmsg": 3} {
		on(name, step{bpfLoad, 0, 0, low(flags)}, step{bpfAnyBit, 0, 1, fastOpen}, refuse(syscall.EPERM), allow)
	}

	// Limits: its own, not another process's.
	on("prlimit64", step{bpfLoad, 0, 0, low(0)}, step{bpfEqual, 1, 0, 0}, refuse(syscall.EPERM), allow)

	// File times: of a file it has open, not of one it names.
	on("utimensat", step{bpfLoad, 0, 0, low(1)}, step{bpfEqual, 0, 2, 0}, step{bpfLoad, 0, 0, high(1)}, step{bpfEqual, 1, 0, 0},
		refuse(syscall.EPERM), allow)

	return append(prog, allow)
}

func limitCalls() error {
	const setSeccomp, modeFilter = 22, 2
	prog := filter()
	fprog := struct {
		n     uint16
		steps *step
	}{uint16(len(prog)), &prog[0]}
	if err := prctl(setSeccomp, modeFilter, uintptr(unsafe.Pointer(&fprog)), 0, 0); err != nil {
		return fmt.Errorf("limiting system calls: %w", err)
	}
	return nil
}
