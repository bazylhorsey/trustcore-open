// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package witness

import "syscall"

// lock takes the file for this process. Opening it without sharing is the
// lock, and it goes away with the process, however it ends.
func lock(path string) (release func(), err error) {
	name, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	const share = 0
	h, err := syscall.CreateFile(name, syscall.GENERIC_READ|syscall.GENERIC_WRITE, share, nil,
		syscall.OPEN_ALWAYS, syscall.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return nil, err
	}
	return func() { _ = syscall.CloseHandle(h) }, nil
}
