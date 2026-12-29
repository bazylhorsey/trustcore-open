// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package durable replaces files so that a power cut cannot leave half of one.
package durable

import (
	"os"
	"path/filepath"
	"runtime"
)

// Write replaces the file at path. After a crash or a power cut the file
// holds either what it held before or all of data. When Write has returned
// without an error, it holds data.
func Write(path string, data []byte, mode os.FileMode) error {
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if serr := f.Sync(); err == nil {
		err = serr
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	if runtime.GOOS == "windows" {
		return nil // a directory cannot be synced there, and does not need to be
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
