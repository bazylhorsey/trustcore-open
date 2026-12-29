// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/connector"
	"github.com/bazylhorsey/trustcore-open/hosttools"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/officerules"
	"github.com/bazylhorsey/trustcore-open/policy"
)

// OfficeRules describes the office's own rules, if this machine has any.
type OfficeRules struct {
	Refuse int      `json:"refuse"` // how many of them refuse
	Ask    int      `json:"ask"`    // how many make a call wait for a person
	Digest string   `json:"digest"` // of the file, as it is in the log and on receipts
	Notes  []string `json:"notes"`  // rules that may not do what was meant, in plain words
}

// loadRules reads the office's rules, if there are any. It refuses a file
// that somebody other than its owner could change, or that an agent could.
func loadRules(cfg Config) (*officerules.Rules, error) {
	if cfg.Rules == "" {
		return nil, nil
	}
	bad := func(format string, a ...any) (*officerules.Rules, error) {
		return nil, fmt.Errorf("%s: %s", cfg.Rules, fmt.Sprintf(format, a...))
	}
	for _, f := range cfg.Folders {
		if f.Write && overlap(cfg.Rules, f.Path) {
			return bad("it is in a folder agents may write to (%s)", f.Name)
		}
	}
	for _, c := range cfg.Connectors {
		if slices.ContainsFunc(c.Write, func(p string) bool { return overlap(cfg.Rules, p) }) {
			return bad("it is where the connector %s may write", c.Name)
		}
	}
	return readRules(cfg.Rules)
}

func readRules(path string) (*officerules.Rules, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Mode().Perm()&0o022 != 0 {
		return nil, fmt.Errorf("%s: accounts other than its owner may change it; run: chmod go-w %s", path, path)
	}
	text, err := io.ReadAll(io.LimitReader(f, officerules.MaxFile+1))
	if err != nil {
		return nil, err
	}
	rules, err := officerules.Parse(text)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return rules, nil
}

// machine lists what there is here for a rule to name.
func machine(cfg Config, connectors []*connector.Connector) officerules.Machine {
	m := officerules.Machine{Actions: []string{"files.list", "files.read", "files.write", "transfer.export"}}
	for _, f := range cfg.Folders {
		m.Resources = append(m.Resources, "files:/"+f.Name)
	}
	for _, q := range cfg.Queues {
		m.Resources = append(m.Resources, "transfer:"+q.Name)
	}
	for _, c := range connectors {
		m.Resources = append(m.Resources, c.Name()+":")
		for _, v := range c.Config().Verbs {
			m.Actions = append(m.Actions, c.Name()+"."+v.Name)
		}
	}
	return m
}

// notes says which rules may not do what was meant on this machine. Beyond
// what officerules can tell, it looks for the files they name.
func notes(r *officerules.Rules, m officerules.Machine, host *hosttools.Host) []string {
	out := append([]string{}, r.Notes(m)...)
	for _, rule := range r.List() {
		for _, res := range rule.Resources() {
			p, isFile := strings.CutPrefix(res, "files:/")
			name, inside, _ := strings.Cut(p, "/")
			if !isFile || inside == "" || !slices.Contains(m.Resources, "files:/"+name) {
				continue
			}
			switch real, there := host.Look("/" + p); {
			case !there:
				out = append(out, fmt.Sprintf("rule %s, on line %d, names %s, and there is nothing by that name now", rule, rule.Line, res))
			case real != "/"+p:
				out = append(out, fmt.Sprintf("rule %s, on line %d, names %s, which leads to files:%s; name that, or a call that goes straight there is not covered", rule, rule.Line, res, real))
			}
		}
	}
	return out
}

func describeRules(r *officerules.Rules, m officerules.Machine, host *hosttools.Host) *OfficeRules {
	if r == nil {
		return nil
	}
	out := &OfficeRules{Digest: r.Digest(), Notes: notes(r, m, host)}
	for _, rule := range r.List() {
		if rule.Ask {
			out.Ask++
		} else {
			out.Refuse++
		}
	}
	return out
}

// RuleCheck is a rules file read against this machine's configuration, for
// trying it out before it is in force. It does not need the service.
type RuleCheck struct {
	Rules   *officerules.Rules
	Machine officerules.Machine
	Notes   []string
	tools   []broker.Tool
	host    *hosttools.Host
}

// CheckRules reads the rules the configuration in dir names, or the ones in
// file if that is not empty.
func CheckRules(dir, file string) (*RuleCheck, error) {
	cfg, err := LoadConfig(dir)
	if err != nil {
		return nil, err
	}
	if file != "" {
		cfg.Rules = file
	}
	if cfg.Rules == "" {
		return nil, fmt.Errorf(`%s names no "rules" file, so only the built-in rules apply here; name a file with --file to try it`, ConfigFile)
	}
	rules, err := loadRules(cfg)
	if err != nil {
		return nil, err
	}
	connectors, err := connector.Parse(cfg.Connectors)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	host, err := hosttools.Open(cfg.Folders, cfg.Queues)
	if err != nil {
		return nil, err
	}
	c := &RuleCheck{Rules: rules, Machine: machine(cfg, connectors), host: host, tools: host.Tools()}
	c.Notes = notes(rules, c.Machine, host)
	for _, one := range connectors {
		c.tools = append(c.tools, one)
	}
	return c, nil
}

// Close releases the folders.
func (c *RuleCheck) Close() { c.host.Close() }

// Trial is what the rules make of one call.
type Trial struct {
	Touches []string // the resource, then whatever else the call touches
	Found   []officerules.Finding
}

// Try says what the rules would make of a call if it were made for who at a
// given time. action is TOOL.VERB, and each argument is NAME=VALUE. It does
// not say whether a grant covers the call, and nothing is run.
func (c *RuleCheck) Try(action string, args []string, who string, at time.Time) (*Trial, error) {
	name, verb, ok := strings.Cut(action, ".")
	i := slices.IndexFunc(c.tools, func(t broker.Tool) bool { return t.Name() == name })
	if !ok || i < 0 {
		return nil, fmt.Errorf("there is no action %q here; there are %s", action, strings.Join(c.Machine.Actions, ", "))
	}
	values, labels := map[string]any{}, map[string]label.Label{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok {
			return nil, fmt.Errorf("write an argument as NAME=VALUE, not %q", a)
		}
		values[k], labels[k] = v, label.Plan
	}
	if name == "transfer" && values["sha256"] == nil {
		values["sha256"] = strings.Repeat("0", 64) // the service fills this in for an agent
	}
	act, err := c.tools[i].Describe(verb, values)
	if err != nil {
		return nil, err
	}
	out := &Trial{Touches: []string{act.Resource}}
	for _, a := range act.Also {
		out.Touches = append(out.Touches, a.Resource)
	}
	out.Found, err = c.Rules.Judge(policy.Request{Who: who, Time: at, Tool: name, Verb: verb, Resource: act.Resource, Effect: act.Effect,
		Args: values, Labels: labels, Also: act.Also, Payload: act.Payload, ToolAsk: act.Ask})
	if err != nil {
		return nil, errors.New("the call could not be put to the rules, so it would be refused")
	}
	return out, nil
}
