// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Command trustcore-broker runs the broker as a service on one machine and
// is also the tool people use to talk to it.
//
//	trustcore-broker init --origin NAME     create the state directory, a key and a configuration
//	trustcore-broker serve                  run the service
//
//	trustcore-broker status                 what is configured, granted and waiting
//	trustcore-broker grant ...              open folders and queues to the agent, for a while
//	trustcore-broker pending                what is waiting for a person
//	trustcore-broker approve ID             say yes to one waiting action
//	trustcore-broker decline ID             say no
//	trustcore-broker screen                 do all of that in a browser
//	trustcore-broker end                    end the grant and write its receipt
//	trustcore-broker receipt TASK           write a receipt again, once more witnesses have signed
//
//	trustcore-broker rules                  read the office's own rules, and try a call against them
//
//	trustcore-broker mcp-stdio              connect agent software that speaks MCP over stdio
//
// Every command takes --dir, the state directory. It defaults to the
// TRUSTCORE_DIR environment variable, then to /var/lib/trustcore.
//
// See docs/broker-service.md.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/bazylhorsey/trustcore-open/connector"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/service"
)

const usage = `usage: trustcore-broker <command> [--dir DIR] [options]

Set up and run
  init --origin NAME   create the state directory, a signing key and a configuration to edit
  serve                run the service until it is stopped
  rules                read the office's own rules, and say what looks wrong with them.
                       It does not need the service to be running.
                         --file FILE          read this file, not the one in the configuration
  rules TOOL.VERB [NAME=VALUE]...
                       what those rules would make of a call; nothing is run
                         --who NAME           the person it is made for (default: you)
                         --at "2026-12-29 18:30"
                                              when it is made (default: now)

People
  status               what is configured, what is granted, what is waiting
  grant                open folders and queues to the agent, for a while
                         --read NAME[/PATH]   may list and read (repeatable)
                         --write NAME[/PATH]  may write (repeatable)
                         --export QUEUE       may ask to export to this queue (repeatable)
                         --use NAME[/PATH]:VERB[,VERB]
                                              may use a connector this way (repeatable)
                         --for MINUTES        how long (default 60, at most 1440)
                         --why "TEXT"         what it is for, in your words
  pending              what is waiting for a person
  approve ID           say yes to one waiting action
  decline ID           say no
  screen               approve and decline in your browser instead
                         --port N             the local port to use (default: any free one)
                         --no-open            print the address and do not start a browser
  end                  end the grant and write its receipt
  receipt TASK         write the receipt of an ended task again, with a proof from the
                       log as it is now. Use it when a receipt was written while a
                       witness was out of reach.

Agent software
  mcp-stdio            speak MCP on standard input and output, relayed to the running service

--dir defaults to $TRUSTCORE_DIR, then to /var/lib/trustcore.
`

type list []string

func (l *list) String() string     { return strings.Join(*l, ",") }
func (l *list) Set(v string) error { *l = append(*l, v); return nil }

func main() {
	connector.Reexec() // when this copy was started to hold a connector, it goes no further
	if len(os.Args) < 2 || os.Args[1] == "-h" || os.Args[1] == "--help" || os.Args[1] == "help" {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "trustcore-broker:", err)
		os.Exit(1)
	}
}

func me() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return os.Getenv("USER")
}

func run(cmd string, args []string) error {
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	def := os.Getenv("TRUSTCORE_DIR")
	if def == "" {
		def = "/var/lib/trustcore"
	}
	dir := fs.String("dir", def, "state directory")
	origin := fs.String("origin", "", "name of this machine's log")
	var read, write, export, use list
	fs.Var(&read, "read", "folder or path the agent may list and read")
	fs.Var(&write, "write", "folder or path the agent may write")
	fs.Var(&export, "export", "queue the agent may ask to export to")
	fs.Var(&use, "use", "connector and what the agent may do with it")
	minutes := fs.Int("for", 60, "minutes the grant lasts")
	why := fs.String("why", "", "what the grant is for")
	port := fs.Int("port", 0, "local port for the approval screen")
	noOpen := fs.Bool("no-open", false, "do not start a browser")
	file := fs.String("file", "", "rules file")
	who := fs.String("who", me(), "the person a call is made for")
	at := fs.String("at", "", "when a call is made")

	// Accept the id before or after the flags.
	var positional []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		positional, args = append(positional, args[0]), args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	positional = append(positional, fs.Args()...)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	client := service.Dial(*dir, me())

	switch cmd {
	case "init":
		if err := service.Init(*dir, *origin); err != nil {
			return err
		}
		fmt.Printf("Created %s.\n\n", *dir)
		fmt.Printf("  %-12s this machine's signing key. It must never leave the machine.\n", service.KeyFile)
		fmt.Printf("  %-12s the public key. Give it to whoever will check the log.\n", service.PublicFile)
		fmt.Printf("  %-12s list the folders and outbound queues here, then start the service.\n", service.ConfigFile)
		fmt.Printf("  %-12s what an MCP client presents, if you turn on the network listener.\n", service.TokenFile)
		return nil

	case "serve":
		s, err := service.Open(ctx, *dir)
		if err != nil {
			return err
		}
		st := s.Status()
		fmt.Printf("trustcore-broker %s serving the log %s\n", st.Version, st.Origin)
		fmt.Printf("  folders: %s\n  queues:  %s\n", orNone(st.Folders), orNone(st.Queues))
		for _, c := range st.Uses {
			fmt.Printf("  connector %s\n", c)
		}
		if st.Witness != nil {
			fmt.Printf("  witness: %s\n", strings.Join(st.Witness.Lines, "\n           "))
		}
		if st.Rules != nil {
			fmt.Printf("  rules:   %s\n", strings.Join(ruleLines(st.Rules), "\n           "))
		}
		fmt.Printf("  people:  %s\n  agents:  %s\n", filepath.Join(*dir, service.SocketFile), filepath.Join(*dir, service.AgentSocketFile))
		if st.Listen != "" {
			fmt.Printf("  MCP:     http://%s/mcp (token in %s), or \"trustcore-broker mcp-stdio\"\n", st.Listen, service.TokenFile)
		} else {
			fmt.Printf("  MCP:     \"trustcore-broker mcp-stdio\"\n")
		}
		fmt.Println("Nothing is open to an agent until a person runs \"trustcore-broker grant\".")
		serveErr := s.Serve(ctx, nil)
		// Give the last receipt and checkpoint time to be written, even
		// though the signal has already cancelled ctx.
		closeErr := s.Close(context.WithoutCancel(ctx))
		return errors.Join(serveErr, closeErr)

	case "status", "pending":
		var st service.Status
		if err := client.Do(ctx, "GET", "/status", nil, &st); err != nil {
			return err
		}
		st = st.Visible()
		if cmd == "status" {
			fmt.Printf("Log      %s (trustcore-broker %s)\n", st.Origin, st.Version)
			if w := st.Witness; w != nil {
				if !w.Enough {
					fmt.Println("         NOT COUNTERSIGNED as the witness policy asks")
				}
				for _, line := range w.Lines {
					fmt.Printf("         %s\n", line)
				}
			}
			fmt.Printf("Folders  %s\nQueues   %s\n", orNone(st.Folders), orNone(st.Queues))
			for _, c := range st.Uses {
				fmt.Printf("Connector %s\n", c)
			}
			if st.Rules != nil {
				fmt.Printf("Rules    %s\n", strings.Join(ruleLines(st.Rules), "\n         "))
			}
			if st.Active == nil {
				fmt.Println("Grant    none. Nothing is open to an agent.")
			} else {
				fmt.Printf("Grant    by %s, until %s (%s)\n", st.Active.Who, st.Active.Until, st.Active.Task)
				for _, a := range st.Active.Allowed {
					fmt.Printf("           may %s\n", a)
				}
			}
		}
		if len(st.Pending) == 0 {
			fmt.Println("Nothing is waiting for a person.")
			return nil
		}
		fmt.Printf("Waiting for a person: %d\n", len(st.Pending))
		for _, p := range st.Pending {
			fmt.Printf("\n  %s\n    %s\n", p.ID, p.Title)
			for _, f := range p.Fields {
				// A value with more than one line is set apart, so that no
				// line of it can pass for another field.
				fmt.Printf("      %-12s %s\n", f.Label, strings.ReplaceAll(f.Value, "\n", "\n                   | "))
			}
			fmt.Printf("    Why it is asking: %s\n", p.Why)
			fmt.Printf("    trustcore-broker approve %s    or    trustcore-broker decline %s\n", p.ID, p.ID)
		}
		return nil

	case "grant":
		var a service.Active
		g := service.Grant{Request: *why, Read: read, Write: write, Export: export, Use: use, Minutes: *minutes}
		if err := client.Do(ctx, "POST", "/grant", g, &a); err != nil {
			return err
		}
		fmt.Printf("Granted by %s until %s. The agent may:\n", a.Who, a.Until)
		for _, line := range a.Allowed {
			fmt.Printf("  %s\n", line)
		}
		fmt.Println("Anything that leaves the machine will wait for \"trustcore-broker approve\".")
		return nil

	case "approve", "decline":
		if len(positional) != 1 {
			return fmt.Errorf("%s needs one approval id; see \"trustcore-broker pending\"", cmd)
		}
		var out service.Answer
		if err := client.Do(ctx, "POST", "/"+cmd, map[string]string{"id": positional[0]}, &out); err != nil {
			return err
		}
		fmt.Printf("%s: %s\n", strings.ToUpper(out.Status), journal.Visible(out.Reason))
		if out.Status == "denied" || out.Status == "failed" {
			return errors.New("it did not go through")
		}
		return nil

	case "screen":
		return serveScreen(ctx, client, *port, !*noOpen)

	case "end":
		var e service.Ended
		if err := client.Do(ctx, "POST", "/end", nil, &e); err != nil {
			return err
		}
		fmt.Printf("Ended %s. Nothing is open to an agent now.\nReceipt: %s\n", e.Task, e.Receipt)
		if e.Missing != "" {
			fmt.Println(journal.Visible(e.Missing))
		}
		return nil

	case "receipt":
		if len(positional) != 1 {
			return errors.New("receipt needs the id of one ended task")
		}
		var e service.Ended
		if err := client.Do(ctx, "POST", "/receipt", map[string]string{"task": positional[0]}, &e); err != nil {
			return err
		}
		fmt.Printf("Wrote %s again.\n", e.Receipt)
		if e.Missing != "" {
			fmt.Println(journal.Visible(e.Missing))
		}
		return nil

	case "rules":
		return checkRules(*dir, *file, *who, *at, positional)

	case "mcp-stdio":
		// One JSON-RPC message per line, in both directions.
		in := bufio.NewScanner(os.Stdin)
		in.Buffer(make([]byte, 64<<10), 4<<20)
		out := bufio.NewWriter(os.Stdout)
		for in.Scan() {
			line := strings.TrimSpace(in.Text())
			if line == "" {
				continue
			}
			answer, err := client.MCP(ctx, []byte(line))
			if err != nil {
				return fmt.Errorf("cannot reach the service: %w", err)
			}
			if answer != nil {
				out.Write(answer)
				out.WriteByte('\n')
				out.Flush()
			}
		}
		return in.Err()
	}
	fmt.Fprint(os.Stderr, usage)
	return fmt.Errorf("unknown command %q", cmd)
}

// ruleLines sums up the office's rules, and says which look wrong.
func ruleLines(r *service.OfficeRules) []string {
	line := fmt.Sprintf("the office's own: %d refuse, %d ask a person", r.Refuse, r.Ask)
	return append([]string{line}, r.Notes...)
}

// checkRules reads a rules file, and tries a call against it if one is given.
func checkRules(dir, file, who, at string, call []string) error {
	c, err := service.CheckRules(dir, file)
	if err != nil {
		return err
	}
	defer c.Close()
	if len(call) == 0 {
		for _, r := range c.Rules.List() {
			does := "refuses"
			if r.Ask {
				does = "asks a person"
			}
			fmt.Printf("%4d  line %-4d %s: %s\n", r.Number, r.Line, does, r.Reason)
		}
		fmt.Printf("\nActions here: %s\nDigest:       %s\n", strings.Join(c.Machine.Actions, ", "), c.Rules.Digest())
		if len(c.Notes) > 0 {
			fmt.Println("\nLook at these again:")
		}
		for _, n := range c.Notes {
			fmt.Printf("  %s\n", journal.Visible(n))
		}
		return nil
	}
	when := time.Now()
	if at != "" {
		if when, err = time.ParseInLocation("2006-01-02 15:04", at, time.Local); err != nil {
			return errors.New(`write the time as "2026-12-29 18:30"`)
		}
	}
	t, err := c.Try(call[0], call[1:], who, when)
	if err != nil {
		return err
	}
	fmt.Printf("%s on %s, for %s, on %s\n", call[0], journal.Visible(strings.Join(t.Touches, " and ")), journal.Visible(who), when.Format("Monday 2006-01-02 at 15:04"))
	for _, f := range t.Found {
		does := "refuses it"
		switch {
		case f.Err != nil:
			does = "cannot be worked out, so the call is refused (" + journal.Visible(f.Err.Error()) + ")"
		case f.Rule.Ask:
			does = "makes it wait for a person"
		}
		fmt.Printf("  rule %s, on line %d, %s: %s\n", f.Rule, f.Rule.Line, does, f.Rule.Reason)
	}
	if len(t.Found) == 0 {
		fmt.Println("  No office rule applies. The grant and the built-in rules still do.")
	}
	return nil
}

func orNone(list []string) string {
	if len(list) == 0 {
		return "none"
	}
	return strings.Join(list, ", ")
}
