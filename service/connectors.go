// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/connector"
	"github.com/bazylhorsey/trustcore-open/egress"
	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/token"
)

// openConnectors starts the configured connectors, if what they are given
// does not undo something else the configuration promises.
func openConnectors(ctx context.Context, dir string, cfg Config, manifest *egress.Manifest) ([]*connector.Connector, error) {
	connectors, err := connector.Open(ctx, cfg.Connectors)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	for _, c := range connectors {
		c := c.Config()
		bad := func(format string, a ...any) error {
			return fmt.Errorf("%s: connector %q: %s", ConfigFile, c.Name, fmt.Sprintf(format, a...))
		}
		if c.Name == "files" || c.Name == "transfer" {
			return nil, bad("the service has a tool with that name already")
		}
		for _, v := range c.Verbs {
			if slices.ContainsFunc(mcpTools, func(t mcpTool) bool { return t.Name == c.Name+"_"+v.Name }) {
				return nil, bad("the service offers agents a tool called %s_%s already", c.Name, v.Name)
			}
		}
		given := append(append([]string{c.Command[0]}, c.Read...), c.Write...)
		for _, p := range given {
			if overlap(p, dir) {
				return nil, bad("%s is in, or holds, the state directory, where the signing key is", p)
			}
		}
		for _, f := range cfg.Folders {
			for _, p := range append([]string{c.Command[0]}, c.Read...) {
				if f.Write && overlap(p, f.Path) {
					return nil, bad("%s is in a folder agents may write to (%s), so an agent could change what the connector does", p, f.Name)
				}
			}
			for _, p := range c.Write {
				if !f.Write && overlap(p, f.Path) {
					return nil, bad("it may change %s, but the folder %s is read-only on this machine", p, f.Name)
				}
			}
		}
		for _, q := range cfg.Queues {
			for _, p := range c.Write {
				if overlap(p, q.Path) {
					return nil, bad("it may change %s, but the queue %s there is a way out that asks a person first", p, q.Name)
				}
			}
		}
		if manifest == nil {
			continue
		}
		// A machine that publishes where it connects must publish this too.
		for _, d := range c.Connect {
			host, port, _ := net.SplitHostPort(d.Address)
			n, _ := strconv.Atoi(port)
			listed, ok := manifest.Allows(host, n)
			if !ok {
				return nil, bad("%s is not in the egress manifest", d.Address)
			}
			if d.Inside && listed.Where != egress.Office {
				return nil, bad("%s is marked inside, but the egress manifest says it is outside", d.Address)
			}
		}
	}
	return connectors, nil
}

// overlap reports whether one path is, or is inside, the other.
func overlap(a, b string) bool {
	real := func(p string) string {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		if r, err := filepath.EvalSymlinks(p); err == nil {
			p = r
		}
		return strings.TrimSuffix(p, "/") + "/"
	}
	a, b = real(a), real(b)
	return strings.HasPrefix(a, b) || strings.HasPrefix(b, a)
}

// useScope reads one --use: NAME[/PATH]:VERB[,VERB].
func (s *Service) useScope(text string) (token.Scope, error) {
	where, verbs, ok := strings.Cut(text, ":")
	name, path, _ := strings.Cut(where, "/")
	for _, c := range s.connectors {
		if c.Name() != name {
			continue
		}
		if !ok || verbs == "" {
			return token.Scope{}, fmt.Errorf("say what it may do, for example %s:%s", where, c.Config().Verbs[0].Name)
		}
		list := strings.Split(verbs, ",")
		for _, v := range list {
			if !slices.ContainsFunc(c.Config().Verbs, func(d connector.Verb) bool { return d.Name == v }) {
				return token.Scope{}, fmt.Errorf("the connector %q cannot %q", name, v)
			}
		}
		return token.NewScope(name+":/"+strings.Trim(path, "/"), list, false, nil), nil
	}
	return token.Scope{}, fmt.Errorf("this machine has no connector called %q", name)
}

// describeConnectors lists what each connector can be asked to do.
func (s *Service) describeConnectors() []string {
	var out []string
	for _, c := range s.connectors {
		var verbs []string
		for _, v := range c.Config().Verbs {
			verbs = append(verbs, fmt.Sprintf("%s (%s)", v.Name, effectWord(v)))
		}
		out = append(out, c.Name()+": "+strings.Join(verbs, ", "))
	}
	return out
}

func effectWord(v connector.Verb) string {
	switch {
	case v.Effect == policy.Send:
		return "sends, asks each time"
	case v.Ask != "":
		return string(v.Effect) + "s, asks each time"
	}
	return string(v.Effect) + "s"
}

// connectorTools describes the connectors to agent software, one tool per verb.
func (s *Service) connectorTools() []mcpTool {
	var out []mcpTool
	for _, c := range s.connectors {
		for _, v := range c.Config().Verbs {
			about := v.About
			switch {
			case v.Effect == policy.Send:
				about += " This reaches outside the office, so it never happens at once: a person approves or declines. The answer gives an approval id."
			case v.Ask != "":
				about += " It never happens at once: a person approves or declines. The answer gives an approval id."
			}
			required, props := []string{}, map[string]string{}
			for _, a := range v.Args {
				props[a.Name] = a.About
				if !a.Optional {
					required = append(required, a.Name)
				}
			}
			out = append(out, mcpTool{c.Name() + "_" + v.Name, about, object(required, props)})
		}
	}
	return out
}

// useConnector runs a connector's tool for the agent. known is false when no
// connector has a tool with that name.
func (s *Service) useConnector(ctx context.Context, name string, args map[string]any) (o broker.Outcome, text string, known bool) {
	conn, verb, _ := strings.Cut(name, "_")
	for _, c := range s.connectors {
		if c.Name() != conn || !slices.ContainsFunc(c.Config().Verbs, func(v connector.Verb) bool { return v.Name == verb }) {
			continue
		}
		o, content := s.call(ctx, conn, verb, args)
		text, _ := content["text"].(string)
		return o, text, true
	}
	return o, "", false
}

var errNothingGranted = errors.New("the grant allows nothing; name at least one folder to read, or a connector to use")
