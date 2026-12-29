// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"time"

	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/screen"
	"github.com/bazylhorsey/trustcore-open/service"
)

// serveScreen runs the approval screen under the account of whoever typed
// the command, until they stop it.
func serveScreen(ctx context.Context, client *service.Client, port int, open bool) error {
	// Find out now, in the terminal, if this person cannot use the broker.
	var st service.Status
	if err := client.Do(ctx, "GET", "/status", nil, &st); err != nil {
		return err
	}
	l, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return err
	}
	code := screen.NewCode()
	address := "http://" + l.Addr().String() + "/"
	fmt.Printf("The approval screen is at  %s\n", address)
	fmt.Printf("Enter this code there:     %s\n\n", code)
	fmt.Printf("Answers are recorded as %s. The code works until you stop this command with Ctrl-C.\n", journal.Visible(st.You))
	fmt.Println("Whoever has the code can approve in your name, so keep it to yourself.")
	if open {
		browse(address)
	}

	srv := &http.Server{Handler: screen.Handler(client, code), ReadHeaderTimeout: 10 * time.Second}
	failed := make(chan error, 1)
	go func() { failed <- srv.Serve(l) }()
	select {
	case err := <-failed:
		return err
	case <-ctx.Done():
	}
	stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err := srv.Shutdown(stop); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	fmt.Println("\nThe approval screen has stopped. The broker is still running.")
	return nil
}

// browse opens the address in the person's browser, if there is one to open.
// The address carries no code: a command line can be read by every account
// on the machine.
func browse(address string) {
	name := "xdg-open"
	if runtime.GOOS == "darwin" {
		name = "open"
	} else if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
		return
	}
	cmd := exec.Command(name, address)
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}
