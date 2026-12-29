// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && (amd64 || arm64)

package connector

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const helperName = "trustcore-connector-sandbox"

// Reexec must be the first thing main does in a program that runs
// connectors. To run one, the broker starts a second copy of its own program,
// and Reexec is where that copy limits itself and then becomes the
// connector. In every other case it returns at once.
func Reexec() {
	if len(os.Args) != 1 || os.Args[0] != helperName {
		return
	}
	status := os.NewFile(fdStatus, "status")
	err := becomeConnector()
	if err != nil {
		fmt.Fprint(status, err)
		os.Exit(1)
	}
	os.Exit(0) // only a try-out gets here
}

// becomeConnector gives up everything the connector is not meant to have and
// then runs it in place of this program. None of it can be undone, by the
// connector or by anything it starts.
func becomeConnector() error {
	// The limits belong to a thread. Running the program from the same thread
	// makes them the limits of the whole of it.
	runtime.LockOSThread()

	in := os.NewFile(fdSpec, "spec")
	text, err := io.ReadAll(in)
	if err != nil {
		return err
	}
	var what spec
	if err := json.Unmarshal(text, &what); err != nil {
		return err
	}
	if err := os.Chdir(what.Scratch); err != nil {
		return err
	}
	syscall.Umask(0o077)

	// Nothing but standard input, output, error and the socket for asking for
	// connections survives into the connector, whatever this program was
	// started with.
	const closeOnExec = 4
	if _, _, e := syscall.Syscall(sysCloseRange, fdConnect+1, uintptr(^uint32(0)), closeOnExec); e != 0 {
		return fmt.Errorf("closing files: %w", e)
	}
	for _, l := range []struct {
		what int
		max  uint64
	}{{syscall.RLIMIT_CORE, 0}, {syscall.RLIMIT_FSIZE, 256 << 20}, {syscall.RLIMIT_NOFILE, 256}} {
		if err := syscall.Setrlimit(l.what, &syscall.Rlimit{Cur: l.max, Max: l.max}); err != nil {
			return fmt.Errorf("setting limits: %w", err)
		}
	}
	if err := dropPrivileges(); err != nil {
		return err
	}
	if err := limitFiles(what); err != nil {
		return err
	}
	if err := limitCalls(); err != nil {
		return err
	}
	if what.TryOut {
		return nil
	}
	return fmt.Errorf("running %s: %w", what.Command[0], syscall.Exec(what.Command[0], what.Command, os.Environ()))
}

func prctl(op, a, b, c, d uintptr) error {
	if _, _, e := syscall.RawSyscall6(syscall.SYS_PRCTL, op, a, b, c, d, 0); e != 0 {
		return e
	}
	return nil
}

// dropPrivileges makes sure that running as root, or running a program that
// is set to run as root, gives nothing extra.
func dropPrivileges() error {
	const (
		capBoundingDrop = 24
		setSecureBits   = 28
		setNoNewPrivs   = 38
		capAmbient      = 47
		ambientClearAll = 4
		noRootLocked    = 0b1111 // root has no special powers, and that is final
	)
	if err := prctl(setNoNewPrivs, 1, 0, 0, 0); err != nil {
		return fmt.Errorf("giving up new privileges: %w", err)
	}
	// Dropping these takes a privilege. An ordinary account has none to drop.
	for c := uintptr(0); c < 64; c++ {
		if prctl(capBoundingDrop, c, 0, 0, 0) != nil {
			break
		}
	}
	_ = prctl(setSecureBits, noRootLocked, 0, 0, 0)
	_ = prctl(capAmbient, ambientClearAll, 0, 0, 0)

	header := struct {
		version uint32
		pid     int32
	}{version: 0x20080522}
	var none [2]struct{ effective, permitted, inheritable uint32 }
	if _, _, e := syscall.RawSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&none)), 0); e != 0 {
		return fmt.Errorf("giving up privileges: %w", e)
	}
	return nil
}

// Landlock's names for what can be done with a file, in the kernel's order.
const (
	fsExecute = 1 << iota
	fsWriteFile
	fsReadFile
	fsReadDir
	fsRemoveDir
	fsRemoveFile
	fsMakeChar
	fsMakeDir
	fsMakeReg
	fsMakeSock
	fsMakeFifo
	fsMakeBlock
	fsMakeSym
	fsRefer
	fsTruncate
	fsIoctlDev

	mayRead  = fsReadFile | fsReadDir
	mayRun   = mayRead | fsExecute
	mayWrite = mayRead | fsWriteFile | fsTruncate | fsRemoveDir | fsRemoveFile | fsMakeDir | fsMakeReg | fsRefer
	aFile    = fsExecute | fsWriteFile | fsReadFile | fsTruncate | fsIoctlDev // what can be allowed on a single file
)

// What every connector may use. A path that does not exist is left out.
var (
	systemPrograms = []string{"/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/nix/store", "/etc/alternatives"}
	systemFiles    = []string{"/etc/ld.so.cache", "/etc/ld.so.conf", "/etc/ld.so.conf.d", "/etc/localtime",
		"/etc/ssl/certs", "/etc/ssl/openssl.cnf", "/etc/ssl/cert.pem", "/etc/pki/tls/certs", "/etc/pki/ca-trust/extracted", "/etc/ca-certificates",
		"/dev/zero", "/dev/random", "/dev/urandom"}
)

// limitFiles uses Landlock to leave the connector the files listed for it
// and nothing else.
func limitFiles(what spec) error {
	const (
		getVersion  = 1
		pathBeneath = 1
	)
	abi, _, e := syscall.Syscall(sysLandlockCreate, 0, 0, getVersion)
	if e != 0 {
		return errors.New("this machine's kernel has no Landlock, or it is turned off; connectors need it (Linux 6.2 or newer)")
	}
	if abi < 3 {
		return errors.New("this machine's Landlock is too old to hold a connector; connectors need Linux 6.2 or newer")
	}
	// Everything the kernel knows how to deny is denied, then the exceptions
	// are listed. Newer kernels can deny more.
	rules := struct{ files, network, scopes uint64 }{files: fsTruncate<<1 - 1}
	size := unsafe.Sizeof(rules.files)
	if abi >= 4 {
		rules.network, size = 0b11, size+8 // binding and connecting
	}
	if abi >= 5 {
		rules.files |= fsIoctlDev
	}
	if abi >= 6 {
		rules.scopes, size = 0b11, size+8 // abstract sockets, and signals to anything outside
	}
	set, _, e := syscall.Syscall(sysLandlockCreate, uintptr(unsafe.Pointer(&rules)), size, 0)
	if e != 0 {
		return fmt.Errorf("limiting files: %w", e)
	}
	allow := func(path string, access uint64, required bool) error {
		const oPath = 0x200000
		fd, err := syscall.Open(path, oPath|syscall.O_CLOEXEC, 0)
		if err != nil {
			if !required && errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("%s: %w", path, err)
		}
		defer syscall.Close(fd)
		var st syscall.Stat_t
		if err := syscall.Fstat(fd, &st); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFDIR {
			access &= aFile
		}
		rule := struct {
			access uint64
			fd     int32
		}{access & rules.files, int32(fd)}
		if _, _, e := syscall.Syscall6(sysLandlockAdd, set, pathBeneath, uintptr(unsafe.Pointer(&rule)), 0, 0, 0); e != 0 {
			return fmt.Errorf("%s: %w", path, e)
		}
		return nil
	}
	type exception struct {
		path     string
		access   uint64
		required bool
	}
	list := []exception{
		{"/dev/null", fsReadFile | fsWriteFile, false},
		{what.Scratch, mayWrite, true},
		{what.Command[0], mayRun, true},
	}
	for _, p := range systemPrograms {
		list = append(list, exception{p, mayRun, false})
	}
	for _, p := range systemFiles {
		list = append(list, exception{p, mayRead, false})
	}
	for _, p := range what.Read {
		list = append(list, exception{filepath.Clean(p), mayRead, true})
	}
	for _, p := range what.Write {
		list = append(list, exception{filepath.Clean(p), mayWrite, true})
	}
	for _, x := range list {
		if err := allow(x.path, x.access, x.required); err != nil {
			return err
		}
	}
	if _, _, e := syscall.RawSyscall(sysLandlockRestrict, set, 0, 0); e != 0 {
		return fmt.Errorf("limiting files: %w", e)
	}
	return nil
}
