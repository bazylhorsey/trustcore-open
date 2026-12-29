// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Command trustcore-verify checks what a box says about itself, using only
// the box's public key. It reads an activity log, a receipt or an egress
// manifest and says, in plain words, whether it holds up.
//
// It contains neither the log writer nor the broker, and reads the log with a
// different library than the one that writes it. What it does share with the
// broker is this repository's record formats and its fixed rules. It needs no
// network and no access to the box, and builds for Linux, macOS and Windows.
//
// Exit status: 0 if everything checked out, 1 if something did not, 2 if the
// command could not run at all (a missing file, a bad option).
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	trustcore "github.com/bazylhorsey/trustcore-open"
	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/egress"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

// Exit statuses.
const (
	exitOK      = 0
	exitProblem = 1
	exitUsage   = 2
)

const usage = `trustcore-verify checks what a box says about itself, using only its public key.

  trustcore-verify log <log directory> --key <public key>
      Check a whole activity log: the signature, every record, and the rules
      the box is supposed to follow.
        --remember <file>  Remember the log's state in a file you keep away from
                           the box. If the file already exists, first check that
                           nothing was changed or removed since it was written.
        --witness <key>    Also insist that this witness countersigned the log.
        --json             Print the result as JSON.

  trustcore-verify records <log directory> --key <public key>
      List the records of a log, each one checked against the signed
      checkpoint before it is shown. This lists; "log" is what judges.
        --task <id>        Only the records of one task.
        --raw              Print each record exactly as it is in the log, one
                           per line, and nothing else.

  trustcore-verify receipt <receipt file> --key <public key>
      Check one receipt.
        --log <directory>  Also check the receipt against the log itself.
        --witness <key>    Also insist that this witness countersigned the receipt,
                           and the log too if one is given.
        --json

  trustcore-verify egress <manifest file>
      Check an egress manifest and list every place the box may connect to.
        --allows <host:port>  Say whether one destination is allowed.
        --json

  trustcore-verify version

--key takes the public key itself, or the path of a file that holds it.
--witness does too, and can be repeated. It also takes a file with a witness
policy, for something like "any two of these three".

Exit status: 0 everything checked out, 1 something did not, 2 the command
could not run (a missing file, a bad option).
`

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return exitUsage
	}
	if !forPrograms(args) {
		stdout, stderr = visible{stdout}, visible{stderr}
	}
	switch args[0] {
	case "log":
		return cmdLog(ctx, args[1:], stdout, stderr)
	case "records":
		return cmdRecords(ctx, args[1:], stdout, stderr)
	case "receipt":
		return cmdReceipt(ctx, args[1:], stdout, stderr)
	case "egress":
		return cmdEgress(args[1:], stdout, stderr)
	case "version", "--version":
		fmt.Fprintf(stdout, "trustcore-verify %s\nrecord formats: %s, %s, %s\n",
			trustcore.Version, journal.EntryType, receipt.StatementType, egress.Type)
		return exitOK
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	fmt.Fprintf(stderr, "trustcore-verify: there is no %q command\n\n%s", args[0], usage)
	return exitUsage
}

// visible spells out characters that would not show up as themselves. A log
// holds names an agent chose, and a name must not be able to rewrite what an
// auditor sees on a terminal.
type visible struct{ w io.Writer }

func (v visible) Write(p []byte) (int, error) {
	if _, err := io.WriteString(v.w, journal.VisibleText(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

// forPrograms reports whether the output is for another program, which gets
// every value exactly as it is.
func forPrograms(args []string) bool {
	for _, a := range args {
		switch strings.TrimLeft(strings.TrimSuffix(a, "=true"), "-") {
		case "json", "raw":
			return strings.HasPrefix(a, "-")
		}
	}
	return false
}

// parse reads flags that may come before or after the file arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var rest []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return rest, nil
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

// badUsage reports a command line that could not be understood.
func badUsage(stdout, stderr io.Writer, err error) int {
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	fmt.Fprintf(stderr, "trustcore-verify: %s\nRun \"trustcore-verify help\" for how to use it.\n", plain(err))
	return exitUsage
}

// readKey returns the public key given on the command line, reading it from
// a file if the argument names one.
func readKey(arg string) (string, error) {
	if arg == "" {
		return "", errors.New("give the box's public key with --key")
	}
	if info, err := os.Stat(arg); err == nil && !info.IsDir() {
		data, err := os.ReadFile(arg)
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(data)), nil
	}
	return strings.TrimSpace(arg), nil
}

// keyName shortens a public key to the part people compare: its name and id.
func keyName(key string) string {
	parts := strings.Split(key, "+")
	if len(parts) >= 2 {
		return parts[0] + "+" + parts[1]
	}
	return key
}

func printJSON(w io.Writer, v any) {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// plain drops the package name that Go errors carry at the front.
func plain(err error) string {
	msg := err.Error()
	for _, prefix := range []string{"audit: ", "receipt: ", "egress: ", "journal: "} {
		msg = strings.TrimPrefix(msg, prefix)
	}
	return msg
}

// when renders a record's time for people.
func when(stamp string) string {
	t, err := time.Parse(journal.TimeFormat, stamp)
	if err != nil {
		return stamp
	}
	return t.UTC().Format("2006-01-02 15:04:05 UTC")
}

// ---- log

type finding struct {
	Record int64  `json:"record"`
	Rule   string `json:"rule"`
	What   string `json:"what"`
}

type history struct {
	File     string `json:"file"`
	Compared bool   `json:"compared"`            // false the first time, when there was nothing to compare with
	Before   int64  `json:"before,omitempty"`    // records the remembered state had
	Problem  string `json:"problem,omitempty"`   // set if the log is not a continuation of that state
	Updated  bool   `json:"updated"`             // the file now holds the log's current state
	NotSaved string `json:"not_saved,omitempty"` // why the file could not be written
}

type logResult struct {
	OK      bool   `json:"ok"`
	Failure string `json:"failure,omitempty"` // why the log cannot be trusted at all

	Log     string `json:"log,omitempty"`
	Key     string `json:"key,omitempty"`
	Records int64  `json:"records"`
	Root    string `json:"root,omitempty"`
	First   string `json:"first_record,omitempty"`
	Last    string `json:"last_record,omitempty"`

	Tasks      int `json:"tasks_started"`
	TasksEnded int `json:"tasks_ended"`
	Resumed    int `json:"tasks_resumed,omitempty"`
	Receipts   int `json:"receipts"`
	Sent       int `json:"sent_outside"`
	Approvals  int `json:"approvals"`
	Refused    int `json:"refused"`
	Unknown    int `json:"unknown_records"`

	History       *history       `json:"history,omitempty"`
	Countersigned *countersigned `json:"countersigned,omitempty"`

	Problems []finding `json:"problems"`
	Warnings []finding `json:"warnings"`
}

func findings(in []audit.Finding) []finding {
	out := make([]finding, len(in))
	for i, f := range in {
		out[i] = finding{f.Index, f.Rule, f.What}
	}
	return out
}

func cmdLog(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("log", flag.ContinueOnError)
	key := fs.String("key", "", "")
	remember := fs.String("remember", "", "")
	var insist witnesses
	fs.Var(&insist, "witness", "")
	asJSON := fs.Bool("json", false, "")
	rest, err := parse(fs, args)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	if len(rest) != 1 {
		return badUsage(stdout, stderr, errors.New("name one log directory"))
	}
	dir := rest[0]
	vkey, err := readKey(*key)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	policy, origin, err := audit.KeyPolicy(vkey)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "checkpoint")); err != nil {
		return badUsage(stdout, stderr, fmt.Errorf("%s does not hold a log: there is no checkpoint file in it", dir))
	}

	res := logResult{Log: origin, Key: keyName(vkey), Problems: []finding{}, Warnings: []finding{}}
	finish := func() int {
		res.OK = res.Failure == "" && len(res.Problems) == 0 && (res.History == nil || res.History.Problem == "") && !res.Countersigned.bad()
		if *asJSON {
			printJSON(stdout, res)
		} else {
			printLog(stdout, res)
		}
		if res.OK {
			return exitOK
		}
		return exitProblem
	}

	l, err := audit.Open(os.DirFS(dir), policy)
	if err != nil {
		res.Failure = plain(err)
		return finish()
	}
	res.Countersigned = insist.check(l.Signed, policy)
	rep, err := l.Check(ctx)
	if err != nil {
		res.Failure = plain(err)
		return finish()
	}
	res.Records, res.Root = rep.Size, rep.Root
	res.First, res.Last = rep.FirstRecord, rep.LastRecord
	res.Tasks, res.TasksEnded, res.Receipts, res.Resumed = rep.Tasks, rep.TasksEnded, rep.Receipts, rep.Resumed
	res.Sent, res.Approvals, res.Refused, res.Unknown = rep.Sent, rep.Approvals, rep.Refused, rep.Other
	res.Problems, res.Warnings = findings(rep.Problems), findings(rep.Warnings)

	if *remember != "" {
		h := &history{File: *remember}
		res.History = h
		older, err := os.ReadFile(*remember)
		switch {
		case err == nil:
			h.Compared = true
			if h.Before, err = l.Extends(ctx, older); err != nil {
				h.Problem = plain(err)
			}
		case !errors.Is(err, os.ErrNotExist):
			return badUsage(stdout, stderr, err)
		}
		// Keep the old state if the log does not continue it: it is the evidence.
		if h.Problem == "" {
			if err := writeFile(*remember, l.Signed); err != nil {
				h.NotSaved = err.Error()
			} else {
				h.Updated = true
			}
		}
	}
	return finish()
}

// writeFile replaces a file in one step, so a crash cannot leave half of it.
func writeFile(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func printLog(w io.Writer, r logResult) {
	fmt.Fprintf(w, "Activity log  %s\n", r.Log)
	if r.Failure != "" {
		fmt.Fprintf(w, "\nThis log cannot be trusted as it stands.\n  %s\n\nFAILED\n", r.Failure)
		return
	}
	fmt.Fprintf(w, "Signature     valid, made with the key you supplied (%s)\n", r.Key)
	r.Countersigned.print(w)
	fmt.Fprintf(w, "Contains      %s, every one matching the signed checkpoint\n", plural(r.Records, "record", "records"))
	if r.First != "" {
		fmt.Fprintf(w, "Covers        %s to %s, by the box's clock\n", when(r.First), when(r.Last))
	}
	if h := r.History; h != nil {
		switch {
		case h.Problem != "":
			fmt.Fprintf(w, "History       DOES NOT MATCH the state remembered in %s\n              %s\n", h.File, h.Problem)
		case h.Compared:
			fmt.Fprintf(w, "History       continues the state remembered in %s (%s then): nothing was changed or removed\n",
				h.File, plural(h.Before, "record", "records"))
		default:
			fmt.Fprintf(w, "History       nothing to compare with yet\n")
		}
		switch {
		case h.Updated && h.Compared:
			fmt.Fprintf(w, "              %s now holds the current state\n", h.File)
		case h.Updated:
			fmt.Fprintf(w, "              the current state is saved in %s; keep that file away from the box\n", h.File)
		case h.NotSaved != "":
			fmt.Fprintf(w, "              could not save the current state: %s\n", h.NotSaved)
		}
	}

	fmt.Fprintf(w, "\nWhat the log shows\n")
	fmt.Fprintf(w, "  %s started, %d ended, %s\n", plural(int64(r.Tasks), "task", "tasks"), r.TasksEnded, plural(int64(r.Receipts), "receipt", "receipts"))
	if r.Resumed > 0 {
		fmt.Fprintf(w, "  a task was picked up again after a restart %s\n", plural(int64(r.Resumed), "time", "times"))
	}
	fmt.Fprintf(w, "  %s sent something outside the office\n", plural(int64(r.Sent), "action", "actions"))
	fmt.Fprintf(w, "  %s by a named person\n", plural(int64(r.Approvals), "approval", "approvals"))
	fmt.Fprintf(w, "  %s refused\n", plural(int64(r.Refused), "action was", "actions were"))
	if r.Unknown > 0 {
		fmt.Fprintf(w, "  %s of a kind this version does not know, and skipped\n", plural(int64(r.Unknown), "record", "records"))
	}

	fmt.Fprintf(w, "\nRules\n")
	if len(r.Problems) == 0 {
		fmt.Fprintf(w, "  No rule was broken.\n")
	} else {
		fmt.Fprintf(w, "  %s:\n", plural(int64(len(r.Problems)), "PROBLEM", "PROBLEMS"))
		for _, f := range r.Problems {
			fmt.Fprintf(w, "  record %d: %s\n      %s\n", f.Record, f.Rule, journal.Visible(f.What))
		}
	}
	if len(r.Warnings) > 0 {
		fmt.Fprintf(w, "\nWorth a look (%d)\n", len(r.Warnings))
		for _, f := range r.Warnings {
			fmt.Fprintf(w, "  record %d: %s\n      %s\n", f.Record, f.Rule, journal.Visible(f.What))
		}
	}
	if r.OK {
		fmt.Fprintf(w, "\nOK\n")
	} else {
		fmt.Fprintf(w, "\nFAILED\n")
	}
}

// ---- receipt

type againstLog struct {
	Directory string    `json:"directory"`
	Failure   string    `json:"failure,omitempty"`
	Records   int64     `json:"records,omitempty"`
	Problems  []finding `json:"problems"` // problems the log shows for this receipt
	Others    int       `json:"other_problems_in_log"`
}

type receiptResult struct {
	OK      bool   `json:"ok"`
	Failure string `json:"failure,omitempty"`

	Key       string             `json:"key,omitempty"`
	Log       string             `json:"log,omitempty"`
	Task      string             `json:"task,omitempty"`
	Who       string             `json:"who,omitempty"`
	Time      string             `json:"time,omitempty"`
	Ended     string             `json:"ended,omitempty"`
	Record    int64              `json:"record"`
	LogSize   int64              `json:"log_size_when_proven"`
	Release   *receipt.Release   `json:"release,omitempty"`
	Sources   []receipt.Source   `json:"sources,omitempty"`
	Outputs   []receipt.Source   `json:"outputs,omitempty"`
	Approvals []receipt.Approval `json:"approvals,omitempty"`
	Entries   *receipt.Entries   `json:"entries,omitempty"`

	Countersigned *countersigned `json:"countersigned,omitempty"`
	AgainstLog    *againstLog    `json:"against_log,omitempty"`
}

func cmdReceipt(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("receipt", flag.ContinueOnError)
	key := fs.String("key", "", "")
	logDir := fs.String("log", "", "")
	var insist witnesses
	fs.Var(&insist, "witness", "")
	asJSON := fs.Bool("json", false, "")
	rest, err := parse(fs, args)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	if len(rest) != 1 {
		return badUsage(stdout, stderr, errors.New("name one receipt file"))
	}
	vkey, err := readKey(*key)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	policy, _, err := audit.KeyPolicy(vkey)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	data, err := os.ReadFile(rest[0])
	if err != nil {
		return badUsage(stdout, stderr, err)
	}

	res := receiptResult{Key: keyName(vkey)}
	finish := func() int {
		res.OK = res.Failure == "" && !res.Countersigned.bad() && (res.AgainstLog == nil || (res.AgainstLog.Failure == "" && len(res.AgainstLog.Problems) == 0))
		if *asJSON {
			printJSON(stdout, res)
		} else {
			printReceipt(stdout, res)
		}
		if res.OK {
			return exitOK
		}
		return exitProblem
	}

	r, err := receipt.Parse(data)
	if err != nil {
		res.Failure = plain(err)
		return finish()
	}
	st := r.Statement
	res.Log, res.Task, res.Who, res.Time, res.Ended = st.Log, st.Task, st.Who, st.Time, st.Ended
	res.Release, res.Sources, res.Outputs, res.Approvals, res.Entries = &st.Release, st.Sources, st.Outputs, st.Approvals, &st.Entries
	proven, err := r.Verify(policy)
	if err != nil {
		res.Failure = plain(err)
		return finish()
	}
	res.Record, res.LogSize = proven.Index, proven.Checkpoint.N
	if signed, err := r.Checkpoint(); err == nil {
		res.Countersigned = insist.check(signed, policy)
	}

	if *logDir != "" {
		a := &againstLog{Directory: *logDir, Problems: []finding{}}
		res.AgainstLog = a
		l, err := audit.Open(os.DirFS(*logDir), policy)
		if err == nil {
			_, err = l.CheckReceipt(ctx, r)
		}
		if err == nil {
			if c := insist.check(l.Signed, policy); c.bad() {
				err = errors.New("the log is not countersigned as you asked: " + c.Problem)
			}
		}
		var rep *audit.Report
		if err == nil {
			rep, err = l.Check(ctx)
		}
		if err != nil {
			a.Failure = plain(err)
			return finish()
		}
		a.Records = rep.Size
		for _, p := range rep.Problems {
			if p.Index == proven.Index {
				a.Problems = append(a.Problems, finding{p.Index, p.Rule, p.What})
			} else {
				a.Others++
			}
		}
	}
	return finish()
}

// oneLine keeps every text a receipt holds on its own line. A receipt that
// does not check out can say anything, and must not be able to print a line
// that looks like the verdict.
func (r *receiptResult) oneLine() {
	texts := []*string{&r.Task, &r.Who, &r.Log, &r.Ended, &r.Time}
	if r.Release != nil {
		rel := *r.Release
		texts = append(texts, &rel.Version, &rel.Policy, &rel.Egress, &rel.Boot)
		if rel.Model != nil {
			m := *rel.Model
			texts = append(texts, &m.Name, &m.Digest)
			rel.Model = &m
		}
		r.Release = &rel
	}
	r.Approvals = slices.Clone(r.Approvals)
	for i := range r.Approvals {
		a := &r.Approvals[i]
		texts = append(texts, &a.By, &a.Action, &a.Time)
	}
	for _, t := range texts {
		*t = journal.Visible(*t)
	}
}

func printReceipt(w io.Writer, r receiptResult) {
	if r.Task == "" {
		fmt.Fprintf(w, "This is not a receipt that can be checked.\n  %s\n\nFAILED\n", r.Failure)
		return
	}
	r.oneLine()
	who := ""
	if r.Who != "" {
		who = ", run for " + r.Who
	}
	fmt.Fprintf(w, "Receipt       task %s%s\n", r.Task, who)
	fmt.Fprintf(w, "Log           %s\n", r.Log)
	if r.Failure != "" {
		fmt.Fprintf(w, "\nThis receipt does not check out.\n  %s\n\nFAILED\n", r.Failure)
		return
	}
	fmt.Fprintf(w, "Proof         valid: this statement is record %d of the log, under a checkpoint of %s\n",
		r.Record, plural(r.LogSize, "record", "records"))
	fmt.Fprintf(w, "              signed with the key you supplied (%s)\n", r.Key)
	r.Countersigned.print(w)
	fmt.Fprintf(w, "Written       %s, by the box's clock\n", when(r.Time))
	if r.Ended != "" {
		fmt.Fprintf(w, "Ended         %s\n", r.Ended)
	}
	if rel := r.Release; rel != nil {
		line := rel.Version
		if line == "" {
			line = "not stated"
		}
		if rel.Model != nil {
			line += "; model " + rel.Model.Name
			if rel.Model.Digest != "" {
				line += " (" + rel.Model.Digest + ")"
			}
		}
		fmt.Fprintf(w, "Software      %s\n", line)
		if rel.Policy != "" {
			fmt.Fprintf(w, "Policy        %s\n", rel.Policy)
		}
		if rel.Egress != "" {
			fmt.Fprintf(w, "Egress list   %s\n", rel.Egress)
		}
		if rel.Boot != "" {
			fmt.Fprintf(w, "Boot state    %s\n", rel.Boot)
		}
	}
	fmt.Fprintf(w, "Read          %s\n", plural(int64(len(r.Sources)), "source", "sources"))
	fmt.Fprintf(w, "Produced      %s\n", plural(int64(len(r.Outputs)), "output", "outputs"))
	if len(r.Approvals) == 0 {
		fmt.Fprintf(w, "Approvals     none\n")
	}
	for i, a := range r.Approvals {
		head := "Approvals    "
		if i > 0 {
			head = "             "
		}
		fmt.Fprintf(w, "%s %s approved \"%s\" at %s (record %d)\n", head, a.By, a.Action, when(a.Time), a.Entry)
	}
	if e := r.Entries; e != nil {
		fmt.Fprintf(w, "Covers        %s of the task, %d to %d\n", plural(int64(e.Count), "activity record", "activity records"), e.First, e.Last)
	}

	if a := r.AgainstLog; a != nil {
		fmt.Fprintf(w, "\nAgainst the log in %s\n", a.Directory)
		switch {
		case a.Failure != "":
			fmt.Fprintf(w, "  The receipt does not match this log.\n  %s\n", a.Failure)
		case len(a.Problems) > 0:
			fmt.Fprintf(w, "  The log does not bear the receipt out:\n")
			for _, f := range a.Problems {
				fmt.Fprintf(w, "  record %d: %s\n      %s\n", f.Record, f.Rule, journal.Visible(f.What))
			}
		default:
			fmt.Fprintf(w, "  Record %d of the log is this statement, and the task's records match what it says.\n", r.Record)
		}
		if a.Others > 0 {
			fmt.Fprintf(w, "  The log has %s elsewhere. Run \"trustcore-verify log\" to see them.\n",
				plural(int64(a.Others), "problem", "problems"))
		}
	} else {
		fmt.Fprintf(w, "\nThis shows the box recorded this statement in its log and cannot quietly change or drop it.\n")
		fmt.Fprintf(w, "It does not by itself show that the statement is true. To check it against the\n")
		fmt.Fprintf(w, "task's own records, add --log <directory>.\n")
	}
	if r.OK {
		fmt.Fprintf(w, "\nOK\n")
	} else {
		fmt.Fprintf(w, "\nFAILED\n")
	}
}

// ---- egress

type egressResult struct {
	OK           bool                 `json:"ok"`
	Problems     []string             `json:"problems"`
	Digest       string               `json:"digest,omitempty"`
	Mode         string               `json:"mode,omitempty"`
	Issued       string               `json:"issued,omitempty"`
	Destinations []egress.Destination `json:"destinations,omitempty"`
	Asked        string               `json:"asked,omitempty"`
	Allowed      *bool                `json:"allowed,omitempty"`
	AllowedBy    string               `json:"allowed_by,omitempty"`
}

func cmdEgress(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("egress", flag.ContinueOnError)
	allows := fs.String("allows", "", "")
	asJSON := fs.Bool("json", false, "")
	rest, err := parse(fs, args)
	if err != nil {
		return badUsage(stdout, stderr, err)
	}
	if len(rest) != 1 {
		return badUsage(stdout, stderr, errors.New("name one manifest file"))
	}
	var host string
	var port int
	if *allows != "" {
		h, p, err := net.SplitHostPort(*allows)
		if err == nil {
			port, err = strconv.Atoi(p)
		}
		if err != nil || port < 1 || port > 65535 {
			return badUsage(stdout, stderr, fmt.Errorf("--allows takes host:port, for example updates.example.com:443"))
		}
		host = h
	}
	data, err := os.ReadFile(rest[0])
	if err != nil {
		return badUsage(stdout, stderr, err)
	}

	res := egressResult{Problems: []string{}, Asked: *allows}
	m, err := egress.Parse(data)
	if err != nil {
		res.Problems = append(res.Problems, unwrap(errors.New(plain(err)))...)
	} else {
		res.OK = true
		res.Digest, res.Mode, res.Issued, res.Destinations = m.Digest(), m.Mode, m.Issued, m.Destinations
		if *allows != "" {
			d, ok := m.Allows(host, port)
			res.Allowed, res.AllowedBy = &ok, d.ID
			res.OK = ok
		}
	}
	if *asJSON {
		printJSON(stdout, res)
	} else {
		printEgress(stdout, res)
	}
	if res.OK {
		return exitOK
	}
	return exitProblem
}

// unwrap splits a joined error into its parts.
func unwrap(err error) []string {
	var out []string
	for _, line := range strings.Split(err.Error(), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func printEgress(w io.Writer, r egressResult) {
	if len(r.Problems) > 0 {
		fmt.Fprintf(w, "This manifest is not valid.\n")
		for _, p := range r.Problems {
			fmt.Fprintf(w, "  %s\n", p)
		}
		fmt.Fprintf(w, "\nFAILED\n")
		return
	}
	fmt.Fprintf(w, "Egress manifest  issued %s\n", r.Issued)
	fmt.Fprintf(w, "Digest           %s\n", r.Digest)
	if r.Mode == egress.AirGapped {
		fmt.Fprintf(w, "Mode             air-gapped: nothing outside the office is reachable\n")
	} else {
		fmt.Fprintf(w, "Mode             allowlist: only the places below are reachable; everything else is refused\n")
	}
	var content int
	for _, d := range r.Destinations {
		if d.Where == egress.Outside && d.Carries == egress.Content {
			content++
		}
	}
	fmt.Fprintf(w, "\n%s", plural(int64(len(r.Destinations)), "destination", "destinations"))
	if content > 0 {
		fmt.Fprintf(w, ", %d outside the office that can receive office content (each use needs a person's approval)", content)
	}
	fmt.Fprintf(w, "\n")
	for _, d := range r.Destinations {
		ports := make([]string, len(d.Ports))
		for i, p := range d.Ports {
			ports[i] = strconv.Itoa(p)
		}
		place := "outside the office"
		if d.Where == egress.Office {
			place = "inside the office"
		}
		starts := "Started by the box, on its own"
		if d.Starts == egress.Person {
			starts = "Started only by something a person asked for"
		}
		approval := "no approval per use"
		if d.Approval == egress.EachTime {
			approval = "a person approves each use"
		}
		word := "port"
		if len(ports) > 1 {
			word = "ports"
		}
		fmt.Fprintf(w, "\n  %s  %s, %s %s %s, %s\n", d.ID, d.Host, d.Protocol, word, strings.Join(ports, ", "), place)
		fmt.Fprintf(w, "      Why        %s\n", d.Purpose)
		fmt.Fprintf(w, "      Carries    %s: %s\n", d.Carries, d.Details)
		fmt.Fprintf(w, "      %s; %s\n", starts, approval)
	}
	if r.Allowed != nil {
		if *r.Allowed {
			fmt.Fprintf(w, "\n%s is allowed, by \"%s\".\n\nOK\n", r.Asked, r.AllowedBy)
		} else {
			fmt.Fprintf(w, "\n%s is not on the list, so it is refused.\n\nNOT ALLOWED\n", r.Asked)
		}
		return
	}
	fmt.Fprintf(w, "\nOK\n")
}
