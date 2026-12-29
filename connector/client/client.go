// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Package client is for writing a connector in Go. A connector in another
// language does the same three things: read one JSON object from standard
// input, write one to standard output, and ask for connections on the socket
// it was given. See docs/connectors.md.
package client

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
)

// Serve answers the one call this program was started for. handle returns
// the text to give back, or an error to report.
func Serve(handle func(verb string, args map[string]string) (string, error)) {
	var call struct {
		Verb string            `json:"verb"`
		Args map[string]string `json:"args"`
	}
	answer := map[string]string{}
	err := json.NewDecoder(os.Stdin).Decode(&call)
	if err == nil {
		answer["text"], err = handle(call.Verb, call.Args)
	}
	if err != nil {
		answer = map[string]string{"error": err.Error()}
	}
	if err := json.NewEncoder(os.Stdout).Encode(answer); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

var dialing sync.Mutex

// Dial returns a connection to address, which must be one the connector's
// configuration lists, written the same way. The broker makes the
// connection and hands it over. TLS, if there is any, is up to the caller.
func Dial(address string) (net.Conn, error) {
	fd, err := strconv.Atoi(os.Getenv("TRUSTCORE_CONNECT_FD"))
	if err != nil {
		return nil, errors.New("this program was not started as a connector")
	}
	dialing.Lock()
	defer dialing.Unlock()
	if err := syscall.Sendmsg(fd, []byte(address), nil, nil, 0); err != nil {
		return nil, fmt.Errorf("asking for a connection: %w", err)
	}
	text, rights := make([]byte, 1024), make([]byte, syscall.CmsgSpace(4))
	n, rn, _, _, err := syscall.Recvmsg(fd, text, rights, 0)
	if err != nil {
		return nil, fmt.Errorf("asking for a connection: %w", err)
	}
	if n == 0 {
		return nil, io.ErrUnexpectedEOF
	}
	if string(text[:n]) != "ok" {
		return nil, errors.New(string(text[:n]))
	}
	msgs, err := syscall.ParseSocketControlMessage(rights[:rn])
	if err != nil || len(msgs) != 1 {
		return nil, errors.New("the broker's answer held no connection")
	}
	fds, err := syscall.ParseUnixRights(&msgs[0])
	if err != nil || len(fds) != 1 {
		return nil, errors.New("the broker's answer held no connection")
	}
	syscall.CloseOnExec(fds[0])
	file := os.NewFile(uintptr(fds[0]), address)
	defer file.Close()
	return net.FileConn(file)
}
