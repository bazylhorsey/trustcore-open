// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "trustcore-broker writes an activity log, which needs Linux or macOS in this release.")
	fmt.Fprintln(os.Stderr, "The verifier, trustcore-verify, runs everywhere.")
	os.Exit(2)
}
