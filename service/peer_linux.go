// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package service

import (
	"net"
	"os/user"
	"strconv"
	"syscall"
)

// peerName returns the login name of the account at the other end of a local
// socket, as the kernel reports it. Nothing the caller says is involved.
func peerName(c net.Conn) (string, bool) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return "", false
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return "", false
	}
	var cred *syscall.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil || serr != nil {
		return "", false
	}
	u, err := user.LookupId(strconv.Itoa(int(cred.Uid)))
	if err != nil {
		return "uid-" + strconv.Itoa(int(cred.Uid)), true
	}
	return u.Username, true
}
