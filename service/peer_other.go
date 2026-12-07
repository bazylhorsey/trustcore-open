// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix && !linux

package service

import "net"

// peerName is only implemented on Linux. Elsewhere the service records the
// name the command-line client sends, which is the caller's own login name.
func peerName(net.Conn) (string, bool) { return "", false }
