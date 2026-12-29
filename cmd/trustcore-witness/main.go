// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Command trustcore-witness countersigns the activity logs of boxes, from a
// machine that is not one of them.
//
//	trustcore-witness init --name NAME      create the directory and a key
//	trustcore-witness add LOG-KEY           countersign the log with this public key
//	trustcore-witness serve                 answer the boxes
//	trustcore-witness status                how far each log had got, and what was refused
//
// See docs/witnesses.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bazylhorsey/trustcore-open/witness"
)

const usage = `usage: trustcore-witness <command> [--dir DIR] [options]

  init --name NAME     create the directory and a key. NAME appears next to this
                       witness's signatures, for example witness.it-provider.example
  add LOG-KEY          countersign the log with this public key from now on. Takes
                       the key itself or a file that holds it (the box's box.pub).
                       Works while the witness is running.
  serve                answer the boxes until stopped
                         --listen ADDRESS   where (default 127.0.0.1:8770)
  status               how far each log had got when it was last countersigned, and
                       what was refused. Exit status 1 if anything needs a person.

--dir defaults to $TRUSTCORE_WITNESS_DIR, then to /var/lib/trustcore-witness.
`

func main() {
	if len(os.Args) < 2 || strings.TrimLeft(os.Args[1], "-") == "help" || os.Args[1] == "-h" {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1], os.Args[2:], os.Stdout); err != nil {
		if !errors.Is(err, errAttention) {
			fmt.Fprintln(os.Stderr, "trustcore-witness:", err)
		}
		os.Exit(1)
	}
}

// errAttention is status's way of saying that a person should look.
var errAttention = errors.New("something needs a person")

func run(ctx context.Context, cmd string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	def := os.Getenv("TRUSTCORE_WITNESS_DIR")
	if def == "" {
		def = "/var/lib/trustcore-witness"
	}
	dir := fs.String("dir", def, "the witness's directory")
	name := fs.String("name", "", "the witness's name")
	listen := fs.String("listen", "127.0.0.1:8770", "address to answer on")
	var positional []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional, args = append(positional, args[0]), args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	positional = append(positional, fs.Args()...)

	switch cmd {
	case "init":
		key, err := witness.Init(*dir, *name)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "Created %s.\n\n", *dir)
		fmt.Fprintf(out, "  %-12s this witness's private key. It must never leave this machine.\n", witness.KeyFile)
		fmt.Fprintf(out, "  %-12s the public key. Give it to whoever checks logs, by a path the boxes cannot touch.\n\n", witness.PublicFile)
		fmt.Fprintf(out, "On a box, put these two lines in a file, with the address this witness can be\nreached at, and name the file as \"witnesses\" in its config.json:\n\n")
		fmt.Fprintf(out, "  witness outside %s http://ADDRESS:8770\n  quorum outside\n\n", key)
		fmt.Fprintf(out, "Then run \"trustcore-witness add\" here with the box's public key (its box.pub).\n")
		return nil

	case "add":
		if len(positional) != 1 {
			return errors.New("add needs one log public key, or a file that holds it")
		}
		key := positional[0]
		if data, err := os.ReadFile(key); err == nil {
			key = string(data)
		}
		log, err := witness.Add(*dir, key)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "This witness countersigns %s from now on.\nIt vouches for what the log does after it first sees it, not for what came before.\n", log)
		return nil

	case "serve":
		return serve(ctx, *dir, *listen, out)

	case "status":
		return status(*dir, out)
	}
	fmt.Fprint(os.Stderr, usage)
	return fmt.Errorf("unknown command %q", cmd)
}

func serve(ctx context.Context, dir, listen string, out io.Writer) error {
	w, err := witness.Open(dir)
	if err != nil {
		return err
	}
	defer w.Close()
	w.Note = func(log, what string) {
		fmt.Fprintf(out, "%s  %s  %s\n", time.Now().UTC().Format("2006-01-02 15:04:05 UTC"), orDash(log), what)
	}
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	logs, err := witness.Logs(dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s answering on %s. Logs it countersigns: %d\n", w.Name(), l.Addr(), len(logs))
	srv := &http.Server{Handler: w, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	stopping, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return srv.Shutdown(stopping)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func status(dir string, out io.Writer) error {
	key, err := os.ReadFile(filepath.Join(dir, witness.PublicFile))
	if err != nil {
		return fmt.Errorf("no witness here: %w (run \"trustcore-witness init\" first)", err)
	}
	logs, err := witness.Logs(dir)
	if err != nil {
		return err
	}
	name, _, _ := strings.Cut(string(key), "+")
	fmt.Fprintf(out, "Witness  %s\nKey      %s\nLogs     %d\n", name, strings.TrimSpace(string(key)), len(logs))
	attention := false
	for _, l := range logs {
		fmt.Fprintf(out, "\n  %s\n", l.Log)
		if l.Signed.IsZero() {
			fmt.Fprintf(out, "    has not asked for a countersignature yet\n")
		} else {
			fmt.Fprintf(out, "    countersigned at %d records, last on %s (%s ago)\n", l.Records,
				l.Signed.Format("2006-01-02 15:04:05 UTC"), time.Since(l.Signed).Round(time.Second))
		}
		if r := l.Refused; r != nil {
			attention = true
			fmt.Fprintf(out, "    REFUSED since then, at %s: %s\n", r.Time, r.Why)
		}
		if l.TwoHistories != "" {
			attention = true
			fmt.Fprintf(out, "    SIGNED TWO HISTORIES: the proof is in %s\n", l.TwoHistories)
		}
	}
	if attention {
		return errAttention
	}
	return nil
}
