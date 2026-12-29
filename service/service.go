// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Package service runs a broker as a long-lived process on one machine: the
// activity log and the signing key stay on disk, people grant, approve and
// decline from the command line over a local socket, and agent software calls
// tools through the Model Context Protocol (MCP).
//
// It adds no rule of its own. Every call goes through broker.Broker, and
// what the broker decides is what happens.
//
// One grant is active at a time. A person starts it, and it ends when they
// end it or when its time runs out. A restart of the service ends it too,
// unless the configuration turns "resume" on: a grant lives in memory on
// purpose, so that nothing a person approved yesterday is still open after a
// reboot.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	trustcore "github.com/bazylhorsey/trustcore-open"
	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/broker"
	"github.com/bazylhorsey/trustcore-open/connector"
	"github.com/bazylhorsey/trustcore-open/egress"
	"github.com/bazylhorsey/trustcore-open/hosttools"
	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/label"
	"github.com/bazylhorsey/trustcore-open/logstore"
	"github.com/bazylhorsey/trustcore-open/receipt"
	"github.com/bazylhorsey/trustcore-open/token"
)

// Files in the state directory.
const (
	ConfigFile      = "config.json"
	KeyFile         = "signing.key"  // the log's private key, unless the configuration names a key command
	PublicFile      = "box.pub"      // the public key, to hand to whoever checks the log
	TokenFile       = "mcp.token"    // what an MCP client must present on the network listener
	SocketFile      = "control.sock" // people: grant, approve, decline, end
	AgentSocketFile = "agent.sock"   // agent software: MCP only
	LogDir          = "log"
	ReceiptDir      = "receipts"
)

// Config is the service's configuration, read from config.json.
type Config struct {
	// Origin names this machine's log, for example "analysis-01.example.com/activity".
	Origin string `json:"origin"`

	// Folders agents can be granted access to, and outbound queues.
	Folders []hosttools.Folder `json:"folders"`
	Queues  []hosttools.Queue  `json:"queues"`

	// Connectors are programs that reach other systems for the agent, each
	// in a sandbox. Linux only.
	Connectors []connector.Config `json:"connectors,omitempty"`

	// Listen is the local address MCP is served on, for example
	// "127.0.0.1:8765". Empty means no network listener: agent software
	// then connects through "trustcore-broker mcp-stdio".
	Listen string `json:"listen,omitempty"`

	// PeopleGroup is the group whose members may grant, approve, decline and
	// end. AgentGroup is the group whose members may make MCP calls through
	// "trustcore-broker mcp-stdio". Each is optional; without it only the
	// service's own account can use that socket. Keep the account the agent
	// software runs under out of PeopleGroup.
	PeopleGroup string `json:"people_group,omitempty"`
	AgentGroup  string `json:"agent_group,omitempty"`

	// KeyCommand, when set, is run at start and must print the log's private
	// key. It is the hook for keeping the key sealed, for example with
	// systemd-creds or a TPM. When empty the key is read from signing.key.
	KeyCommand []string `json:"key_command,omitempty"`

	// Resume keeps a grant, and what is waiting for a person under it, across
	// a restart of the service. Its time keeps running while the service is
	// stopped. Off, a restart ends every grant.
	Resume bool `json:"resume,omitempty"`

	// Model names the model the agent software runs, for receipts. The
	// service cannot check it; it is written down as given.
	Model string `json:"model,omitempty"`

	// EgressManifest is the path of this machine's egress manifest, if it
	// has one. Its digest is copied onto receipts.
	EgressManifest string `json:"egress_manifest,omitempty"`

	// Witnesses is the path of a witness policy, if this machine has its log
	// countersigned from outside. See docs/witnesses.md. It is the only
	// thing that makes the service itself connect to anywhere.
	Witnesses string `json:"witnesses,omitempty"`

	// Rules is the path of the office's own rules, if it has any. They can
	// only refuse more or ask more. See docs/office-rules.md. A change takes
	// effect at the next start.
	Rules string `json:"rules,omitempty"`
}

// LoadConfig reads and checks config.json in dir.
func LoadConfig(dir string) (Config, error) {
	var c Config
	data, err := os.ReadFile(filepath.Join(dir, ConfigFile))
	if err != nil {
		return c, err
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", ConfigFile, err)
	}
	if c.Origin == "" {
		return c, fmt.Errorf("%s: origin is required", ConfigFile)
	}
	return c, nil
}

// Grant is what a person asks for when they open the machine to an agent.
type Grant struct {
	Request string   `json:"request"` // why, in the person's words
	Read    []string `json:"read"`    // folders, or paths inside folders, the agent may list and read
	Write   []string `json:"write"`   // the same, for writing
	Export  []string `json:"export"`  // queues the agent may ask to export to
	Use     []string `json:"use"`     // connectors, as NAME[/PATH]:VERB[,VERB]
	Minutes int      `json:"minutes"` // how long; default 60, at most a day
}

// Status describes the service for a person.
type Status struct {
	Origin  string       `json:"origin"`
	Version string       `json:"version"`
	You     string       `json:"you,omitempty"` // the name an answer from this caller would be recorded under
	Listen  string       `json:"listen,omitempty"`
	Folders []string     `json:"folders"`
	Queues  []string     `json:"queues"`
	Uses    []string     `json:"connectors,omitempty"` // each connector and what it can be asked to do
	Witness *Witness     `json:"witness,omitempty"`    // set when the log is countersigned from outside
	Rules   *OfficeRules `json:"rules,omitempty"`      // set when the office has rules of its own
	Active  *Active      `json:"active,omitempty"`
	Pending []Waiting    `json:"pending"`
}

// Active describes the grant in force.
type Active struct {
	Task    string   `json:"task"`
	Who     string   `json:"who"`
	Request string   `json:"request,omitempty"` // why, in the person's words
	Until   string   `json:"until"`
	Allowed []string `json:"allowed"`
}

// Waiting is an action waiting for a person.
type Waiting struct {
	ID     string         `json:"id"`
	Title  string         `json:"title"`
	Fields []broker.Field `json:"fields"`
	Why    string         `json:"why"`
	Asked  string         `json:"asked"`      // when
	Undo   bool           `json:"reversible"` // whether it can be taken back afterwards
}

// Witness describes how the log stands with those who countersign it.
type Witness struct {
	Enough bool     `json:"enough"` // the newest checkpoint carries the countersignatures the policy asks for
	Lines  []string `json:"lines"`  // one per witness, in plain words
}

// Answer is what approving or declining a waiting action returns.
type Answer struct {
	Status string `json:"status"`          // executed, declined, denied or failed
	Reason string `json:"reason"`          // in plain words
	Entry  uint64 `json:"entry,omitempty"` // the last log record written for it
}

// Ended is what ending a grant returns.
type Ended struct {
	Task    string `json:"task"`
	Receipt string `json:"receipt"`           // path of the receipt file
	Missing string `json:"missing,omitempty"` // what the receipt lacks that a later one could have, in plain words
}

type active struct {
	task, token, who, request string
	until                     time.Time
	allowed                   []string
	timer                     *time.Timer
}

// settled is what became of an action that waited for a person.
type settled struct {
	how  string
	text string // what it returned, if it ran and returned something
}

// Service is a running broker with its log.
type Service struct {
	dir   string
	cfg   Config
	host  *hosttools.Host
	store *logstore.Store
	b     *broker.Broker

	connectors []*connector.Connector
	witnesses  *audit.Witnesses // nil when nobody countersigns the log
	rules      *OfficeRules     // nil when the office has none of its own

	mu      sync.Mutex
	cur     *active
	settled map[string]settled // by approval id: how it ended, for the agent to ask about
}

// Open starts the service on the state directory dir.
func Open(ctx context.Context, dir string) (*Service, error) {
	cfg, err := LoadConfig(dir)
	if err != nil {
		return nil, err
	}
	key, err := loadKey(ctx, dir, cfg)
	if err != nil {
		return nil, err
	}
	if name, _, _ := strings.Cut(strings.TrimPrefix(key, "PRIVATE+KEY+"), "+"); name != cfg.Origin {
		return nil, fmt.Errorf("the signing key is for the log %q, but %s says %q", name, ConfigFile, cfg.Origin)
	}
	release := receipt.Release{Version: trustcore.Version}
	if cfg.Model != "" {
		release.Model = &receipt.Model{Name: cfg.Model}
	}
	var manifest *egress.Manifest
	if cfg.EgressManifest != "" {
		data, err := os.ReadFile(cfg.EgressManifest)
		if err != nil {
			return nil, err
		}
		if manifest, err = egress.Parse(data); err != nil {
			return nil, fmt.Errorf("%s: %w", cfg.EgressManifest, err)
		}
		release.Egress = manifest.Digest()
	}
	rules, err := loadRules(cfg)
	if err != nil {
		return nil, err
	}
	if rules != nil {
		release.Policy = rules.Digest()
	}
	witnesses, policy, err := loadWitnesses(cfg, manifest)
	if err != nil {
		return nil, err
	}
	connectors, err := openConnectors(ctx, dir, cfg, manifest)
	if err != nil {
		return nil, err
	}
	host, err := hosttools.Open(cfg.Folders, cfg.Queues)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, ReceiptDir), 0o700); err != nil {
		host.Close()
		return nil, err
	}
	logstore.SetLibraryLogOutput(io.Discard)
	store, err := logstore.Open(ctx, filepath.Join(dir, LogDir), key, logstore.Options{Witnesses: policy})
	if err != nil {
		host.Close()
		return nil, err
	}
	tools := host.Tools()
	for _, c := range connectors {
		tools = append(tools, c)
	}
	bc := broker.Config{Log: store, Origin: store.Origin(), Tools: tools, Release: release}
	if rules != nil {
		bc.Extra = rules
	}
	fail := func(err error) (*Service, error) {
		store.Close(ctx)
		host.Close()
		return nil, err
	}
	if cfg.Resume {
		st, err := newState(dir, key, store)
		if err != nil {
			return fail(err)
		}
		bc.State = st
	} else if err := os.Remove(filepath.Join(dir, StateFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(err) // it would come back to life if resume were turned on again
	}
	b, err := broker.New(ctx, bc)
	if err != nil {
		return fail(err)
	}
	s := &Service{dir: dir, cfg: cfg, host: host, store: store, b: b, connectors: connectors, witnesses: witnesses,
		rules: describeRules(rules, machine(cfg, connectors), host), settled: map[string]settled{}}
	for _, r := range b.Resumed() {
		s.pickUp(ctx, r)
	}
	return s, nil
}

// pickUp makes a grant from before a restart the active one again. If its
// time ran out while the service was stopped, it is ended and gets its
// receipt.
func (s *Service) pickUp(ctx context.Context, r broker.Resumed) {
	a := &active{task: r.Task, token: r.Token, who: r.Who, request: r.Request, until: r.Expires}
	for _, sc := range r.Scopes {
		a.allowed = append(a.allowed, sc.Describe())
	}
	over := !time.Now().Before(r.Expires)
	s.mu.Lock()
	if !over {
		s.watch(a)
	}
	s.cur = a
	s.mu.Unlock()
	if over {
		_, _ = s.endTask(ctx, r.Task, "The grant's time ran out while the service was stopped")
	}
}

// watch ends a grant a moment before the broker would, so that its receipt
// is kept.
func (s *Service) watch(a *active) {
	a.timer = time.AfterFunc(max(time.Until(a.until)-2*time.Second, 0), func() {
		_, _ = s.endTask(context.Background(), a.task, "The grant's time ran out")
	})
}

// Close stops the service. It ends the active grant and writes its receipt,
// unless grants are kept across a restart. Then it closes the log.
func (s *Service) Close(ctx context.Context) error {
	if s.cfg.Resume {
		s.mu.Lock()
		if s.cur != nil && s.cur.timer != nil {
			s.cur.timer.Stop()
		}
		s.mu.Unlock()
	} else {
		_, _ = s.End(ctx, "The service stopped")
	}
	err := s.store.Close(ctx)
	s.host.Close()
	return err
}

// scopes turns a person's request into exact scopes, checking every name
// against what this machine has.
func (s *Service) scopes(g Grant) ([]token.Scope, error) {
	folders := map[string]hosttools.Folder{}
	for _, f := range s.host.Folders() {
		folders[f.Name] = f
	}
	verbs := map[string][]string{}
	add := func(list []string, write bool) error {
		for _, p := range list {
			p = "/" + strings.Trim(p, "/")
			name, _, _ := strings.Cut(p[1:], "/")
			f, ok := folders[name]
			if !ok {
				return fmt.Errorf("this machine has no folder called %q", name)
			}
			if write && !f.Write {
				return fmt.Errorf("the folder %q is read-only on this machine", name)
			}
			if write {
				verbs[p] = append(verbs[p], "write")
			} else {
				verbs[p] = append(verbs[p], "list", "read")
			}
		}
		return nil
	}
	if err := add(g.Read, false); err != nil {
		return nil, err
	}
	if err := add(g.Write, true); err != nil {
		return nil, err
	}
	paths := make([]string, 0, len(verbs))
	for p := range verbs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []token.Scope
	for _, p := range paths {
		out = append(out, token.NewScope("files:"+p, verbs[p], false, nil))
	}
	queues := map[string]bool{}
	for _, q := range s.host.Queues() {
		queues[q] = true
	}
	for _, q := range g.Export {
		if !queues[q] {
			return nil, fmt.Errorf("this machine has no outbound queue called %q", q)
		}
		out = append(out, token.NewScope("transfer:"+q, []string{"export"}, false, nil))
	}
	for _, u := range g.Use {
		scope, err := s.useScope(u)
		if err != nil {
			return nil, err
		}
		out = append(out, scope)
	}
	if len(out) == 0 {
		return nil, errNothingGranted
	}
	return out, nil
}

// Grant opens the machine to the agent, as far as g says, in who's name.
func (s *Service) Grant(ctx context.Context, who string, g Grant) (Active, error) {
	if who == "" {
		return Active{}, errors.New("a grant must come from a named person")
	}
	scopes, err := s.scopes(g)
	if err != nil {
		return Active{}, err
	}
	ttl := time.Duration(g.Minutes) * time.Minute
	if ttl <= 0 {
		ttl = broker.DefaultTTL
	}
	if ttl > broker.MaxTTL {
		return Active{}, fmt.Errorf("a grant may last at most %s", broker.MaxTTL)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil {
		return Active{}, fmt.Errorf("a grant from %s is already active; end it first", s.cur.who)
	}
	var allowed []string
	for _, sc := range scopes {
		allowed = append(allowed, sc.Describe())
	}
	plan := broker.Plan{Who: who, Request: g.Request, Scopes: scopes, TTL: ttl,
		Summary: "An agent connected over MCP may: " + strings.Join(allowed, "; ")}
	task, tok, err := s.b.StartTask(ctx, plan)
	if err != nil {
		return Active{}, err
	}
	// Say in the log what kind of agent this is, so that nobody reading it
	// later assumes more than was in force.
	_ = s.b.Note(ctx, task, journal.System, "", "single agent over MCP: what the agent reads is returned to it as text", nil)
	a := &active{task: task, token: tok, who: who, request: g.Request, until: time.Now().Add(ttl), allowed: allowed}
	s.watch(a)
	s.cur = a
	s.settled = map[string]settled{} // answers from an earlier grant are of no use to this one
	return a.describe(), nil
}

func (a *active) describe() Active {
	return Active{Task: a.task, Who: a.who, Request: a.request, Until: a.until.UTC().Format(time.RFC3339), Allowed: a.allowed}
}

// End ends the active grant and writes its receipt to the receipts directory.
func (s *Service) End(ctx context.Context, reason string) (Ended, error) {
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	if cur == nil {
		return Ended{}, errors.New("no grant is active")
	}
	return s.endTask(ctx, cur.task, reason)
}

func (s *Service) endTask(ctx context.Context, task, reason string) (Ended, error) {
	s.mu.Lock()
	if s.cur == nil || s.cur.task != task {
		s.mu.Unlock()
		return Ended{}, errors.New("that grant has already ended")
	}
	if s.cur.timer != nil {
		s.cur.timer.Stop()
	}
	s.cur = nil
	s.mu.Unlock()

	index, err := s.b.EndTask(ctx, task, reason)
	if err != nil {
		return Ended{}, err
	}
	return s.writeReceipt(ctx, task, index)
}

func (s *Service) writeReceipt(ctx context.Context, task string, index uint64) (Ended, error) {
	rc, err := s.store.Receipt(ctx, index)
	if err != nil {
		return Ended{}, err
	}
	path := filepath.Join(s.dir, ReceiptDir, task+".txt")
	if err := os.WriteFile(path, rc.Marshal(), 0o640); err != nil {
		return Ended{}, err
	}
	e := Ended{Task: task, Receipt: path}
	if s.witnesses != nil {
		signed, err := rc.Checkpoint()
		if err == nil {
			_, err = s.witnesses.Check(signed)
		}
		if err != nil {
			e.Missing = "The receipt is not countersigned: " + strings.Join(s.witness().Lines, "; ") +
				". Once it is, \"trustcore-broker receipt " + task + "\" writes the receipt again with the countersignature."
		}
	}
	return e, nil
}

// Receipt writes the receipt of a task that has ended again, with a proof
// against the log as it is now. The statement in it stays the same.
func (s *Service) Receipt(ctx context.Context, task string) (Ended, error) {
	if task != filepath.Base(task) || strings.HasPrefix(task, ".") {
		return Ended{}, errors.New("that is not a task's id")
	}
	data, err := os.ReadFile(filepath.Join(s.dir, ReceiptDir, task+".txt"))
	if err != nil {
		return Ended{}, fmt.Errorf("there is no receipt for a task called %s", task)
	}
	old, err := receipt.Parse(data)
	if err != nil {
		return Ended{}, err
	}
	index, err := old.Index()
	if err != nil {
		return Ended{}, err
	}
	return s.writeReceipt(ctx, task, index)
}

// Status reports what is configured, what is granted and what is waiting.
func (s *Service) Status() Status {
	st := Status{Origin: s.cfg.Origin, Version: trustcore.Version, Listen: s.cfg.Listen,
		Queues: s.host.Queues(), Uses: s.describeConnectors(), Witness: s.witness(), Rules: s.rules, Folders: []string{}, Pending: []Waiting{}}
	for _, f := range s.host.Folders() {
		name := f.Name
		if !f.Write {
			name += " (read-only)"
		}
		st.Folders = append(st.Folders, name)
	}
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	if cur != nil {
		a := cur.describe()
		st.Active = &a
		for _, p := range s.b.Pending(cur.task) {
			st.Pending = append(st.Pending, Waiting{ID: p.ID, Title: p.Preview.Title, Fields: p.Preview.Fields, Why: p.Reason,
				Asked: p.Asked, Undo: p.Preview.Reversible})
		}
	}
	return st
}

// Approve records who's yes and runs the action. Decline records their no.
func (s *Service) Approve(ctx context.Context, id, who string) broker.Outcome {
	o := s.b.Approve(ctx, id, who)
	s.settle(id, o, "approved by "+who)
	return o
}

func (s *Service) Decline(ctx context.Context, id, who string) broker.Outcome {
	o := s.b.Decline(ctx, id, who)
	s.settle(id, o, "declined by "+who)
	return o
}

func (s *Service) settle(id string, o broker.Outcome, how string) {
	if o.Status == broker.Denied && strings.Contains(o.Reason, "no pending approval") {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch o.Status {
	case broker.Executed:
		var text string
		if s.cur != nil {
			text = inWords(o, s.open(s.cur.task, o))
		}
		s.settled[id] = settled{how: how + "; it ran", text: text}
	case broker.Declined:
		s.settled[id] = settled{how: how + "; nothing happened"}
	case broker.Failed:
		s.settled[id] = settled{how: how + "; it did not go through: " + o.Reason}
	default:
		s.settled[id] = settled{how: how + "; it did not run: " + o.Reason}
	}
}

// call makes one tool call for the agent under the active grant, and turns
// handles in the result back into the content behind them.
//
// That last step is the difference between this service and a system built
// around the broker's reader and planner split. Here one model both reads
// content and decides what to do next. See docs/broker-service.md.
func (s *Service) call(ctx context.Context, tool, verb string, args map[string]any) (broker.Outcome, map[string]any) {
	s.mu.Lock()
	cur := s.cur
	s.mu.Unlock()
	if cur == nil {
		return broker.Outcome{Status: broker.Denied,
			Reason: "no person has opened this machine to an agent; someone must run \"trustcore-broker grant\" first"}, nil
	}
	o := s.b.Call(ctx, cur.token, journal.Planner, tool, verb, args)
	return o, s.open(cur.task, o)
}

// open takes out the content behind the handles in an outcome.
func (s *Service) open(task string, o broker.Outcome) map[string]any {
	content := map[string]any{}
	if handles, ok := o.Output["handles"].(map[string]any); ok {
		for name, h := range handles {
			if ref, ok := label.AsRef(h); ok {
				if v, err := s.b.Handles().Take(task, ref.Handle); err == nil {
					content[name] = v.Value
				}
			}
		}
	}
	return content
}
