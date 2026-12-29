// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/bazylhorsey/trustcore-open/audit"
	"github.com/bazylhorsey/trustcore-open/hosttools"
	"github.com/bazylhorsey/trustcore-open/receipt"
)

const origin = "analysis-01.lab.example/activity"

// aTime is a time as the log writes it.
var aTime = regexp.MustCompile(`"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z"`)

type box struct {
	t     *testing.T
	dir   string // state
	data  string // folders and the queue
	token string
	addr  string
	stop  func()
	c     *Client
	n     int
	s     *Service
}

// start sets up a state directory and a small machine, and runs the service.
func start(t *testing.T) *box { return startWith(t, nil) }

// startWith is start with a change to the configuration.
func startWith(t *testing.T, change func(*box, *Config)) *box {
	t.Helper()
	// A socket's path must be short, and a test's own temporary directory
	// can be long on macOS.
	dir, err := os.MkdirTemp("/tmp", "tc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	b := &box{t: t, dir: filepath.Join(dir, "state"), data: filepath.Join(dir, "data")}
	for _, d := range []string{"runs/2026-114", "results", "compounds", "out"} {
		if err := os.MkdirAll(filepath.Join(b.data, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b.put("runs/2026-114/readings.csv", "well,od450\nA1,0.412\n")
	b.put("compounds/CX-4471.sdf", "CONFIDENTIAL structure")
	if err := Init(b.dir, origin); err != nil {
		t.Fatal(err)
	}
	if err := Init(b.dir, origin); err == nil {
		t.Fatal("init wrote over an existing state directory")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	b.addr = l.Addr().String()
	l.Close()
	cfg := Config{Origin: origin, Listen: b.addr, Model: "test-model",
		Folders: []hosttools.Folder{
			{Name: "runs", Path: filepath.Join(b.data, "runs")},
			{Name: "results", Path: filepath.Join(b.data, "results"), Write: true},
			{Name: "compounds", Path: filepath.Join(b.data, "compounds")}},
		Queues: []hosttools.Queue{{Name: "qa-review", Path: filepath.Join(b.data, "out")}}}
	if change != nil {
		change(b, &cfg)
	}
	text, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(b.dir, ConfigFile), text, 0o600); err != nil {
		t.Fatal(err)
	}
	tok, _ := os.ReadFile(filepath.Join(b.dir, TokenFile))
	b.token = strings.TrimSpace(string(tok))
	b.c = Dial(b.dir, "priya")
	b.run()
	return b
}

func (b *box) put(name, text string) {
	if err := os.WriteFile(filepath.Join(b.data, name), []byte(text), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

// run starts the service and arranges for it to be stopped.
func (b *box) run() {
	b.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	s, err := Open(ctx, b.dir)
	if err != nil {
		cancel()
		b.t.Fatal(err)
	}
	b.s = s
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		err := s.Serve(ctx, ready)
		if cerr := s.Close(context.Background()); err == nil {
			err = cerr
		}
		done <- err
	}()
	select {
	case <-ready:
	case err := <-done:
		cancel()
		b.t.Fatal(err)
	}
	stopped := false
	b.stop = func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		if err := <-done; err != nil {
			b.t.Errorf("the service stopped with: %v", err)
		}
	}
	b.t.Cleanup(b.stop)
}

// who is the name the service will have recorded for this test's requests:
// the test's own account on Linux, the name the client sent elsewhere.
func (b *box) who() string {
	var st Status
	b.do("GET", "/status", nil, &st)
	if st.Active == nil {
		b.t.Fatal("no active grant")
	}
	return st.Active.Who
}

func (b *box) do(method, path string, in, out any) {
	b.t.Helper()
	if err := b.c.Do(context.Background(), method, path, in, out); err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
}

// tool calls one MCP tool through the agent socket and returns its text.
func (b *box) tool(name string, args map[string]any) (string, bool) {
	b.t.Helper()
	b.n++
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": b.n, "method": "tools/call",
		"params": map[string]any{"name": name, "arguments": args}})
	raw, err := b.c.MCP(context.Background(), msg)
	if err != nil {
		b.t.Fatal(err)
	}
	var res struct {
		Result struct {
			Content []struct{ Type, Text string }
			IsError bool
		}
		Error *rpcError
	}
	if err := json.Unmarshal(raw, &res); err != nil || res.Error != nil || len(res.Result.Content) != 1 {
		b.t.Fatalf("%s: %s", name, raw)
	}
	return res.Result.Content[0].Text, res.Result.IsError
}

func (b *box) refused(name string, args map[string]any, why string) {
	b.t.Helper()
	text, failed := b.tool(name, args)
	if !failed || !strings.Contains(text, why) {
		b.t.Errorf("%s %v: wanted a refusal mentioning %q, got %q (error %v)", name, args, why, text, failed)
	}
}

func approvalID(t *testing.T, text string) string {
	t.Helper()
	_, id, ok := strings.Cut(text, "Approval id: ")
	if !ok {
		t.Fatalf("no approval id in %q", text)
	}
	id, _, _ = strings.Cut(id, "\n")
	return id
}

func (b *box) check() *audit.Report {
	b.t.Helper()
	key, err := os.ReadFile(filepath.Join(b.dir, PublicFile))
	if err != nil {
		b.t.Fatal(err)
	}
	policy, _, err := audit.KeyPolicy(string(key))
	if err != nil {
		b.t.Fatal(err)
	}
	log, err := audit.Open(os.DirFS(filepath.Join(b.dir, LogDir)), policy)
	if err != nil {
		b.t.Fatal(err)
	}
	rep, err := log.Check(context.Background())
	if err != nil {
		b.t.Fatal(err)
	}
	if !rep.OK() {
		b.t.Fatalf("the verifier found problems: %v", rep.Problems)
	}
	for i, rec := range log.Records(context.Background()) {
		// A time such as 09:41:10.412345Z would look like the reading 0.412.
		said := aTime.ReplaceAllString(string(rec), "")
		for _, text := range []string{"0.412", "CONFIDENTIAL", "Verdict: pass", b.data} {
			if strings.Contains(said, text) {
				b.t.Errorf("record %d holds content or a real path: %q", i, text)
			}
		}
	}
	return rep
}

func TestAGrantFromStartToReceipt(t *testing.T) {
	b := start(t)

	// Before anyone grants anything, nothing works, and that is not an error
	// of the protocol: the agent is told why.
	b.refused("read_file", map[string]any{"path": "/runs/2026-114/readings.csv"}, "no person has opened")
	if text, _ := b.tool("access_status", nil); !strings.Contains(text, "Nothing is open") {
		t.Fatal(text)
	}

	// Grants are checked against what the machine has.
	for _, bad := range []Grant{
		{},
		{Read: []string{"nope"}},
		{Read: []string{"runs"}, Write: []string{"runs"}},
		{Read: []string{"runs"}, Export: []string{"vendor"}},
		{Read: []string{"runs"}, Minutes: 60 * 25},
	} {
		if err := b.c.Do(context.Background(), "POST", "/grant", bad, nil); err == nil {
			t.Errorf("the grant %+v was accepted", bad)
		}
	}

	g := Grant{Request: "Summarise run 2026-114 for QA", Read: []string{"runs/2026-114", "results"},
		Write: []string{"results"}, Export: []string{"qa-review"}, Minutes: 30}
	var a Active
	b.do("POST", "/grant", g, &a)
	if len(a.Allowed) != 3 || a.Who == "" {
		t.Fatalf("%+v", a)
	}
	if err := b.c.Do(context.Background(), "POST", "/grant", g, nil); err == nil {
		t.Fatal("a second grant was accepted while one was active")
	}
	who := b.who()

	if text, _ := b.tool("access_status", nil); !strings.Contains(text, "files:/runs/2026-114") || !strings.Contains(text, who) {
		t.Fatal(text)
	}
	if text, failed := b.tool("read_file", map[string]any{"path": "/runs/2026-114/readings.csv"}); failed || text != "well,od450\nA1,0.412\n" {
		t.Fatalf("%q %v", text, failed)
	}
	if text, failed := b.tool("list_files", map[string]any{"path": "/runs/2026-114"}); failed || text != "readings.csv" {
		t.Fatalf("%q %v", text, failed)
	}

	// Outside the grant.
	b.refused("read_file", map[string]any{"path": "/compounds/CX-4471.sdf"}, "no grant")
	b.refused("list_files", map[string]any{"path": "/runs"}, "no grant")
	b.refused("read_file", map[string]any{"path": "/runs/2026-114/../../compounds/CX-4471.sdf"}, "must be absolute")
	b.refused("write_file", map[string]any{"path": "/runs/2026-114/x.txt", "text": "x"}, "read-only")
	b.refused("export_file", map[string]any{"file": "/compounds/CX-4471.sdf", "to": "qa-review"}, "no grant")
	b.refused("export_file", map[string]any{"file": "/runs/2026-114/readings.csv", "to": "vendor"}, "no outbound queue")

	// Inside the grant, an export still waits. The person declines the raw data.
	raw, failed := b.tool("export_file", map[string]any{"file": "/runs/2026-114/readings.csv", "to": "qa-review"})
	if failed || !strings.Contains(raw, "Nothing has left") {
		t.Fatal(raw)
	}
	var st Status
	b.do("GET", "/status", nil, &st)
	if len(st.Pending) != 1 || st.Pending[0].Title != "Export /runs/2026-114/readings.csv to qa-review" {
		t.Fatalf("%+v", st.Pending)
	}
	shown := fmt.Sprint(st.Pending[0].Fields)
	if !strings.Contains(shown, "20 bytes") || !strings.Contains(shown, "SHA-256") {
		t.Fatalf("the person is not shown what would leave: %s", shown)
	}
	rawID := approvalID(t, raw)
	if text, _ := b.tool("approval_status", map[string]any{"id": rawID}); !strings.Contains(text, "Still waiting") {
		t.Fatal(text)
	}
	var out struct{ Status, Reason string }
	b.do("POST", "/decline", map[string]string{"id": rawID}, &out)
	if out.Status != "declined" {
		t.Fatalf("%+v", out)
	}
	if text, _ := b.tool("approval_status", map[string]any{"id": rawID}); !strings.Contains(text, "Declined by "+who) {
		t.Fatal(text)
	}
	if left, _ := os.ReadDir(filepath.Join(b.data, "out")); len(left) != 0 {
		t.Fatalf("something left the machine: %v", left)
	}

	// The summary: written, shown, changed behind the person's back, refused,
	// asked again, approved, exported.
	if text, failed := b.tool("write_file", map[string]any{"path": "/results/summary.txt", "text": "Verdict: pass\n"}); failed {
		t.Fatal(text)
	}
	first, _ := b.tool("export_file", map[string]any{"file": "/results/summary.txt", "to": "qa-review"})
	b.put("results/summary.txt", "Verdict: pass\nplus everything else\n")
	b.do("POST", "/approve", map[string]string{"id": approvalID(t, first)}, &out)
	if out.Status != "failed" || !strings.Contains(out.Reason, "changed after it was shown") {
		t.Fatalf("%+v", out)
	}
	b.put("results/summary.txt", "Verdict: pass\n")
	second, _ := b.tool("export_file", map[string]any{"file": "/results/summary.txt", "to": "qa-review"})
	b.do("POST", "/approve", map[string]string{"id": approvalID(t, second)}, &out)
	if out.Status != "executed" {
		t.Fatalf("%+v", out)
	}
	if got, _ := os.ReadFile(filepath.Join(b.data, "out", "summary.txt")); string(got) != "Verdict: pass\n" {
		t.Fatalf("%q", got)
	}
	// An id can be answered once.
	b.do("POST", "/approve", map[string]string{"id": approvalID(t, second)}, &out)
	if out.Status != "denied" {
		t.Fatalf("%+v", out)
	}

	// End: a receipt is written, and the grant is gone.
	var e Ended
	b.do("POST", "/end", nil, &e)
	b.refused("read_file", map[string]any{"path": "/runs/2026-114/readings.csv"}, "no person has opened")
	if err := b.c.Do(context.Background(), "POST", "/end", nil, nil); err == nil {
		t.Fatal("ended twice")
	}
	data, err := os.ReadFile(e.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	rc, err := receipt.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	stm := rc.Statement
	if stm.Who != who || len(stm.Approvals) != 2 || stm.Release.Model == nil || stm.Release.Model.Name != "test-model" {
		t.Fatalf("%+v", stm)
	}
	exported := false
	for _, o := range stm.Outputs {
		exported = exported || o.Ref == "transfer:qa-review/summary.txt"
	}
	if !exported {
		t.Fatalf("the receipt does not name the export: %+v", stm.Outputs)
	}

	b.stop()
	rep := b.check()
	if rep.Sent != 1 || rep.Approvals != 2 || rep.Decisions["declined"] != 1 || rep.Tasks != 1 || rep.Receipts != 1 {
		t.Fatalf("%+v", rep)
	}
}

func TestARestartEndsTheGrant(t *testing.T) {
	b := start(t)
	b.do("POST", "/grant", Grant{Read: []string{"runs"}, Export: []string{"qa-review"}}, nil)
	waiting, _ := b.tool("export_file", map[string]any{"file": "/runs/2026-114/readings.csv", "to": "qa-review"})
	id := approvalID(t, waiting)

	b.stop()
	b.run()

	b.refused("read_file", map[string]any{"path": "/runs/2026-114/readings.csv"}, "no person has opened")
	var out struct{ Status, Reason string }
	b.do("POST", "/approve", map[string]string{"id": id}, &out)
	if out.Status != "denied" {
		t.Fatalf("an approval from before the restart went through: %+v", out)
	}
	if left, _ := os.ReadDir(filepath.Join(b.data, "out")); len(left) != 0 {
		t.Fatalf("something left the machine: %v", left)
	}
	// The log carries on under the same key, and still checks out.
	b.do("POST", "/grant", Grant{Read: []string{"runs"}}, nil)
	if text, failed := b.tool("read_file", map[string]any{"path": "/runs/2026-114/readings.csv"}); failed {
		t.Fatal(text)
	}
	b.stop()
	if rep := b.check(); rep.Tasks != 2 || rep.Sent != 0 {
		t.Fatalf("%+v", rep)
	}
}

func TestAGrantRunsOut(t *testing.T) {
	b := start(t)
	b.do("POST", "/grant", Grant{Read: []string{"runs"}, Minutes: 1}, nil)
	var st Status
	b.do("GET", "/status", nil, &st)
	// What the service's timer does when the time is up.
	e, err := b.s.endTask(context.Background(), st.Active.Task, "The grant's time ran out")
	if err != nil {
		t.Fatal(err)
	}
	b.refused("read_file", map[string]any{"path": "/runs/2026-114/readings.csv"}, "no person has opened")
	data, err := os.ReadFile(e.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	if rc, err := receipt.Parse(data); err != nil || rc.Statement.Ended != "The grant's time ran out" {
		t.Fatalf("%+v %v", rc.Statement, err)
	}
	// A new grant can follow at once.
	b.do("POST", "/grant", Grant{Read: []string{"runs"}}, nil)
}

func TestMCPProtocol(t *testing.T) {
	b := start(t)
	ask := func(msg string) map[string]any {
		t.Helper()
		raw, err := b.c.MCP(context.Background(), []byte(msg))
		if err != nil {
			t.Fatal(err)
		}
		if raw == nil {
			return nil
		}
		var out map[string]any
		if err := json.Unmarshal(raw, &out); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return out
	}
	init := ask(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	res := init["result"].(map[string]any)
	if res["protocolVersion"] != "2025-06-18" || res["serverInfo"].(map[string]any)["name"] != "trustcore-broker" {
		t.Fatalf("%v", init)
	}
	// A version this server does not know is answered with one it does.
	init = ask(`{"jsonrpc":"2.0","id":"a","method":"initialize","params":{"protocolVersion":"1999-01-01"}}`)
	if init["result"].(map[string]any)["protocolVersion"] != protocolVersions[0] || init["id"] != "a" {
		t.Fatalf("%v", init)
	}
	if got := ask(`{"jsonrpc":"2.0","method":"notifications/initialized"}`); got != nil {
		t.Fatalf("a notification was answered: %v", got)
	}
	if got := ask(`{"jsonrpc":"2.0","id":2,"method":"ping"}`); got["result"] == nil || got["error"] != nil {
		t.Fatalf("%v", got)
	}
	list := ask(`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	tools := list["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(mcpTools) {
		t.Fatalf("%v", tools)
	}
	for _, raw := range tools {
		tool := raw.(map[string]any)
		schema := tool["inputSchema"].(map[string]any)
		if tool["name"] == "" || tool["description"] == "" || schema["type"] != "object" || schema["required"] == nil {
			t.Errorf("%v", tool)
		}
	}
	for msg, code := range map[string]float64{
		`{"jsonrpc":"2.0","id":4,"method":"resources/list"}`:                            -32601,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_all"}}`: -32602,
		`not json`:              -32600,
		`{"id":6,"method":"x"}`: -32600,
	} {
		got := ask(msg)
		if e, _ := got["error"].(map[string]any); e == nil || e["code"] != code {
			t.Errorf("%s: %v", msg, got)
		}
	}

	// The network listener: the same protocol, behind a token, for local
	// programs that are not a web page.
	post := func(body string, header map[string]string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("POST", "http://"+b.addr+"/mcp", strings.NewReader(body))
		for k, v := range header {
			req.Header.Set(k, v)
		}
		res, err := (&http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(data)
	}
	auth := map[string]string{"Authorization": "Bearer " + b.token}
	if code, _ := post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, nil); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	if code, _ := post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, map[string]string{"Authorization": "Bearer wrong"}); code != http.StatusUnauthorized {
		t.Errorf("wrong token: %d", code)
	}
	if code, _ := post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		map[string]string{"Authorization": auth["Authorization"], "Origin": "https://evil.example"}); code != http.StatusForbidden {
		t.Errorf("a web page's origin: %d", code)
	}
	if code, body := post(`{"jsonrpc":"2.0","id":1,"method":"ping"}`, auth); code != 200 || !strings.Contains(body, `"result":{}`) {
		t.Errorf("%d %s", code, body)
	}
	if code, _ := post(`{"jsonrpc":"2.0","method":"notifications/initialized"}`, auth); code != http.StatusAccepted {
		t.Errorf("notification: %d", code)
	}
	if code, body := post(`[{"jsonrpc":"2.0","id":1,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":2,"method":"ping"}]`, auth); code != 200 || strings.Count(body, `"result"`) != 2 {
		t.Errorf("batch: %d %s", code, body)
	}
	// People's commands are not on the network listener, and MCP is the only
	// thing on the agent socket.
	req, _ := http.NewRequest("POST", "http://"+b.addr+"/approve", strings.NewReader(`{"id":"x"}`))
	req.Header.Set("Authorization", auth["Authorization"])
	if res, err := http.DefaultTransport.(*http.Transport).Clone().RoundTrip(req); err != nil || res.StatusCode != http.StatusNotFound {
		t.Errorf("approve over the network: %v %v", res, err)
	}
	if res, err := b.c.agent.Post("http://trustcore/approve", "application/json", strings.NewReader(`{"id":"x"}`)); err != nil || res.StatusCode != http.StatusNotFound {
		t.Errorf("approve over the agent socket: %v %v", res, err)
	}
}

func TestConfigAndKey(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "tc-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	ctx := context.Background()
	if err := Init(dir, ""); err == nil {
		t.Fatal("init without a name")
	}
	if err := Init(dir, origin); err != nil {
		t.Fatal(err)
	}
	for name, mode := range map[string]os.FileMode{KeyFile: 0o600, TokenFile: 0o600, ConfigFile: 0o600, PublicFile: 0o644} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", name, info.Mode().Perm(), err)
		}
	}
	write := func(c string) {
		if err := os.WriteFile(filepath.Join(dir, ConfigFile), []byte(c), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fails := func(what, want string) {
		t.Helper()
		s, err := Open(ctx, dir)
		if err == nil {
			s.Close(ctx)
			t.Fatalf("%s: the service started", what)
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: %v", what, err)
		}
	}
	write(`{"origin":"` + origin + `","surprise":true}`)
	fails("an unknown setting", "surprise")
	write(`{"origin":"someone-else.example/activity"}`)
	fails("a key for another log", "signing key is for the log")
	write(`{"origin":"` + origin + `","folders":[{"name":"x","path":"/does/not/exist"}]}`)
	fails("a missing folder", "folder \"x\"")

	// A key that other accounts can read is refused.
	write(`{"origin":"` + origin + `"}`)
	os.Chmod(filepath.Join(dir, KeyFile), 0o644)
	fails("a readable key", "chmod 600")
	os.Chmod(filepath.Join(dir, KeyFile), 0o600)

	// The key command: the key comes from a program, and the file can go.
	key := filepath.Join(dir, KeyFile)
	sealed := filepath.Join(dir, "sealed")
	if err := os.Rename(key, sealed); err != nil {
		t.Fatal(err)
	}
	fails("no key at all", "no signing key")
	write(`{"origin":"` + origin + `","key_command":["cat","` + sealed + `"]}`)
	s, err := Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	write(`{"origin":"` + origin + `","key_command":["false"]}`)
	fails("a key command that fails", "key command failed")

	// The listener must be local.
	os.Rename(sealed, key)
	write(`{"origin":"` + origin + `","listen":"0.0.0.0:8765"}`)
	s, err = Open(ctx, dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Serve(ctx, nil); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("listening on every address: %v", err)
	}
	s.Close(ctx)
}
