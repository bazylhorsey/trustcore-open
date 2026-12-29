// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package witness

import (
	"os"
	"syscall"
)

// lock takes the file for this process. The lock goes away with the process,
// however it ends.
func lock(path string) (release func(), err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
