// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package screen

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/bazylhorsey/trustcore-open/hosttools"
	"github.com/bazylhorsey/trustcore-open/service"
)

type rig struct {
	t      *testing.T
	data   string
	client *service.Client
	stop   func()
	code   string
	web    *httptest.Server
}

// start runs a real service with one folder and one queue, a grant that
// covers both, and the screen in front of it.
func start(t *testing.T) *rig {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "tc-") // a socket's path must be short
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	r := &rig{t: t, data: filepath.Join(dir, "data")}
	for _, d := range []string{"results", "out"} {
		if err := os.MkdirAll(filepath.Join(r.data, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(dir, "state")
	if err := service.Init(state, "analysis-01.lab.example/activity"); err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(service.Config{Origin: "analysis-01.lab.example/activity",
		Folders: []hosttools.Folder{{Name: "results", Path: filepath.Join(r.data, "results"), Write: true}},
		Queues:  []hosttools.Queue{{Name: "qa-review", Path: filepath.Join(r.data, "out")}}})
	if err := os.WriteFile(filepath.Join(state, service.ConfigFile), cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s, err := service.Open(ctx, state)
	if err != nil {
		cancel()
		t.Fatal(err)
	}
	ready, done := make(chan struct{}), make(chan error, 1)
	go func() {
		err := s.Serve(ctx, ready)
		if cerr := s.Close(context.Background()); err == nil {
			err = cerr
		}
		done <- err
	}()
	<-ready
	stopped := false
	r.stop = func() {
		if !stopped {
			stopped = true
			cancel()
			if err := <-done; err != nil {
				t.Error(err)
			}
		}
	}
	t.Cleanup(r.stop)
	r.client = service.Dial(state, "priya")
	if err := r.client.Do(ctx, "POST", "/grant", service.Grant{Request: "Summarise the run", Read: []string{"results"},
		Write: []string{"results"}, Export: []string{"qa-review"}}, nil); err != nil {
		t.Fatal(err)
	}
	r.code = NewCode()
	r.web = httptest.NewServer(Handler(r.client, r.code))
	t.Cleanup(r.web.Close)
	return r
}

// agent makes one MCP tool call and returns the text of the answer.
func (r *rig) agent(tool string, args map[string]any) string {
	r.t.Helper()
	msg, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}})
	raw, err := r.client.MCP(context.Background(), msg)
	if err != nil {
		r.t.Fatal(err)
	}
	var res struct {
		Result struct{ Content []struct{ Text string } }
	}
	if err := json.Unmarshal(raw, &res); err != nil || len(res.Result.Content) != 1 {
		r.t.Fatalf("%s: %s", tool, raw)
	}
	return res.Result.Content[0].Text
}

// ask writes a file and asks to export it.
func (r *rig) ask(name, text string) {
	r.t.Helper()
	r.agent("write_file", map[string]any{"path": "/results/" + name, "text": text})
	if got := r.agent("export_file", map[string]any{"file": "/results/" + name, "to": "qa-review"}); !strings.Contains(got, "Waiting for a person") {
		r.t.Fatal(got)
	}
}

func (r *rig) send(method, path, body string, header map[string]string) (int, string, http.Header) {
	r.t.Helper()
	req, _ := http.NewRequest(method, r.web.URL+path, strings.NewReader(body))
	for k, v := range header {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(data), res.Header
}

func (r *rig) with() map[string]string { return map[string]string{"Authorization": "Bearer " + r.code} }

func (r *rig) state() service.Status {
	r.t.Helper()
	code, body, _ := r.send("GET", "/state", "", r.with())
	var st service.Status
	if err := json.Unmarshal([]byte(body), &st); err != nil || code != 200 {
		r.t.Fatalf("%d %s", code, body)
	}
	return st
}

func (r *rig) out() []string {
	entries, err := os.ReadDir(filepath.Join(r.data, "out"))
	if err != nil {
		r.t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

func TestApproveAndDecline(t *testing.T) {
	r := start(t)
	r.ask("raw.csv", "a,b\n")
	r.ask("summary.txt", "Verdict: pass\n")

	st := r.state()
	if len(st.Pending) != 2 || st.You == "" || st.Active == nil || st.Active.Request != "Summarise the run" {
		t.Fatalf("%+v", st)
	}
	if p := st.Pending[0]; p.Title != "Export /results/raw.csv to qa-review" || p.Asked == "" || p.Undo || len(p.Fields) != 4 {
		t.Fatalf("%+v", p)
	}
	answer := func(command, id string) service.Answer {
		t.Helper()
		code, body, _ := r.send("POST", command, `{"id":"`+id+`"}`, r.with())
		var a service.Answer
		if err := json.Unmarshal([]byte(body), &a); err != nil || code != 200 {
			t.Fatalf("%d %s", code, body)
		}
		return a
	}
	if a := answer("/decline", st.Pending[0].ID); a.Status != "declined" || a.Entry == 0 {
		t.Fatalf("%+v", a)
	}
	if a := answer("/approve", st.Pending[1].ID); a.Status != "executed" || !strings.Contains(a.Reason, "approved by "+st.You) {
		t.Fatalf("%+v", a)
	}
	// An answer counts once.
	if a := answer("/approve", st.Pending[0].ID); a.Status != "denied" {
		t.Fatalf("%+v", a)
	}
	if got := r.out(); len(got) != 1 || got[0] != "summary.txt" {
		t.Fatalf("%v left the machine", got)
	}
	if code, body, _ := r.send("POST", "/end", "", r.with()); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if st := r.state(); st.Active != nil || len(st.Pending) != 0 {
		t.Fatalf("%+v", st)
	}
}

// Every account on the machine can connect to the screen, the agent's too.
func TestNothingWithoutTheCode(t *testing.T) {
	r := start(t)
	r.ask("summary.txt", "Verdict: pass\n")
	id := r.state().Pending[0].ID

	for what, header := range map[string]map[string]string{
		"no code":            {},
		"an empty code":      {"Authorization": "Bearer "},
		"another run's code": {"Authorization": "Bearer " + NewCode()},
		"part of the code":   {"Authorization": "Bearer " + r.code[:11]},
		"a longer code":      {"Authorization": "Bearer " + r.code + "a"},
		"no scheme":          {"Authorization": r.code},
		"a cookie":           {"Cookie": "code=" + r.code},
	} {
		for _, call := range [][2]string{{"GET", "/state"}, {"POST", "/approve"}, {"POST", "/decline"}, {"POST", "/end"}} {
			code, body, _ := r.send(call[0], call[1]+"?code="+r.code, `{"id":"`+id+`"}`, header)
			if code != http.StatusUnauthorized || strings.Contains(body, "summary") {
				t.Errorf("%s with %s: %d %s", call[1], what, code, body)
			}
		}
	}
	if len(r.state().Pending) != 1 || len(r.out()) != 0 {
		t.Fatal("a request without the code changed something")
	}
	// Spacing and capitals are forgiven, because people type.
	loose := map[string]string{"Authorization": "Bearer " + strings.ToUpper(strings.ReplaceAll(r.code, "-", " "))}
	if code, _, _ := r.send("GET", "/state", "", loose); code != 200 {
		t.Errorf("the code typed with spaces and capitals: %d", code)
	}
	// Nothing but these is served, and only by the right method.
	for _, call := range [][2]string{{"GET", "/approve"}, {"GET", "/status"}, {"POST", "/grant"}, {"GET", "/page/index.html"}, {"GET", "/screen.go"}} {
		if code, _, _ := r.send(call[0], call[1], "", r.with()); code != http.StatusNotFound && code != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", call[0], call[1], code)
		}
	}
}

func TestOtherWebPagesCannotUseIt(t *testing.T) {
	r := start(t)
	// A name someone else owns, pointed at this machine.
	for _, host := range []string{"evil.example", "evil.example:80", "127.0.0.1.evil.example", "localhost.evil.example:80", ""} {
		h := r.with()
		h["Host"] = host
		if host == "" {
			h["Host"] = "."
		}
		for _, path := range []string{"/", "/state"} {
			if code, _, _ := r.send("GET", path, "", h); code != http.StatusForbidden {
				t.Errorf("%s asked for as %q: %d", path, host, code)
			}
		}
	}
	for _, host := range []string{"localhost:9000", "127.0.0.1", "[::1]:9000"} { // a forwarded port
		h := r.with()
		h["Host"] = host
		if code, _, _ := r.send("GET", "/state", "", h); code != 200 {
			t.Errorf("asked for as %q: %d", host, code)
		}
	}
	// A page elsewhere asks before it may send the header. It is never told yes.
	_, _, h := r.send("OPTIONS", "/approve", "", map[string]string{"Origin": "https://evil.example",
		"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization"})
	for k := range h {
		if strings.HasPrefix(k, "Access-Control-") {
			t.Errorf("the screen answered a cross-site request with %s", k)
		}
	}
	for _, path := range []string{"/", "/page.js", "/state", "/nothing"} {
		_, _, h := r.send("GET", path, "", r.with())
		if csp := h.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") ||
			strings.Contains(csp, "unsafe") || h.Get("X-Frame-Options") != "DENY" || h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %v", path, h)
		}
	}
}

// The agent picks file names, and the person decides by reading them.
func TestNamesAreShownAsTheyAre(t *testing.T) {
	r := start(t)
	r.ask("report\u202egpj.exe", "x")
	r.ask("clean\u009b2K\u00a0\u200b.txt", "x")
	st := r.state()
	for i, want := range []string{`report\u{202E}gpj.exe`, `clean\u{9B}2K\u{A0}\u{200B}.txt`} {
		if p := st.Pending[i]; !strings.Contains(p.Title, want) || !strings.Contains(p.Fields[0].Value, want) {
			t.Errorf("%+v", p)
		}
	}
}

func TestWhenTheBrokerIsGone(t *testing.T) {
	r := start(t)
	r.stop()
	if code, body, _ := r.send("GET", "/state", "", r.with()); code != http.StatusBadGateway || !strings.Contains(body, "cannot reach the service") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body, _ := r.send("POST", "/approve", `{}`, r.with()); code != http.StatusBadRequest {
		t.Fatalf("%d %s", code, body)
	}
}

// The page draws names an agent chose. It must never treat one as markup,
// and its policy allows no script that is not in its own file.
func TestThePageNeverBuildsMarkup(t *testing.T) {
	js, _ := page.ReadFile("page/page.js")
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "Function(", "DOMParser", "srcdoc", ".href"} {
		if strings.Contains(string(js), bad) {
			t.Errorf("page.js uses %s", bad)
		}
	}
	html, _ := page.ReadFile("page/index.html")
	if regexp.MustCompile(`(?i)<script[^>]*>[^<]|\son[a-z]+=|\sstyle=|<style|https?://`).Match(html) {
		t.Error("index.html has inline script or style, or loads something from elsewhere")
	}
}

func TestCodes(t *testing.T) {
	seen := map[string]bool{}
	for range 1000 {
		c := NewCode()
		if !regexp.MustCompile(`^([a-hjkmnp-z2-9]{5}-){2}[a-hjkmnp-z2-9]{5}$`).MatchString(c) || seen[c] {
			t.Fatal(c)
		}
		seen[c] = true
	}
}
