// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build !linux || !(amd64 || arm64)

package connector

import (
	"context"
	"errors"

	"github.com/bazylhorsey/trustcore-open/policy"
)

var errUnsupported = errors.New("connectors run only on Linux 6.2 or newer, on x86-64 or 64-bit Arm, because their sandbox depends on it")

// Reexec does nothing here. See the Linux version.
func Reexec() {}

func tryOut(context.Context, Config) error { return errUnsupported }

func run(context.Context, Config, policy.Effect, []byte) (outcome, error) {
	return outcome{}, errUnsupported
}
