// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/bazylhorsey/trustcore-open/broker"
)

const maxBody = 4 << 20

type connKey struct{}

// Serve listens on the control socket, and on the MCP address if one is
// configured, until ctx is cancelled. ready, if not nil, is closed once both
// are accepting connections.
//
// There are two sockets, so that the account an agent runs under never needs
// access to the one people use.
//
// The control socket is how people act: grant, approve, decline, end. It is a
// file, usable by the service's account and one group, so the operating
// system decides who may approve. On Linux the service records the caller's
// account as the kernel reports it.
//
// The agent socket carries MCP and nothing else, for agent software started
// through "trustcore-broker mcp-stdio".
func (s *Service) Serve(ctx context.Context, ready chan<- struct{}) error {
	ul, err := s.listen(SocketFile, s.cfg.PeopleGroup)
	if err != nil {
		return err
	}
	defer os.Remove(filepath.Join(s.dir, SocketFile))
	al, err := s.listen(AgentSocketFile, s.cfg.AgentGroup)
	if err != nil {
		ul.Close()
		return err
	}
	defer os.Remove(filepath.Join(s.dir, AgentSocketFile))

	control := http.NewServeMux()
	control.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		st := s.Status()
		st.You = who(r)
		send(w, st)
	})
	control.HandleFunc("POST /grant", func(w http.ResponseWriter, r *http.Request) {
		var g Grant
		if !receive(w, r, &g) {
			return
		}
		a, err := s.Grant(r.Context(), who(r), g)
		if err != nil {
			problem(w, err)
			return
		}
		send(w, a)
	})
	control.HandleFunc("POST /end", func(w http.ResponseWriter, r *http.Request) {
		e, err := s.End(r.Context(), "Ended by "+who(r))
		if err != nil {
			problem(w, err)
			return
		}
		send(w, e)
	})
	answer := func(decide func(context.Context, string, string) broker.Outcome) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var in struct {
				ID string `json:"id"`
			}
			if !receive(w, r, &in) {
				return
			}
			o := decide(r.Context(), in.ID, who(r))
			send(w, Answer{Status: string(o.Status), Reason: o.Reason, Entry: o.Entry})
		}
	}
	control.HandleFunc("POST /receipt", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Task string `json:"task"`
		}
		if !receive(w, r, &in) {
			return
		}
		e, err := s.Receipt(r.Context(), in.Task)
		if err != nil {
			problem(w, err)
			return
		}
		send(w, e)
	})
	control.HandleFunc("POST /approve", answer(s.Approve))
	control.HandleFunc("POST /decline", answer(s.Decline))
	agent := http.NewServeMux()
	agent.HandleFunc("POST /mcp", s.mcpHTTP)

	servers := []*http.Server{
		{Handler: control, ReadHeaderTimeout: 10 * time.Second,
			ConnContext: func(ctx context.Context, c net.Conn) context.Context { return context.WithValue(ctx, connKey{}, c) }},
		{Handler: agent, ReadHeaderTimeout: 10 * time.Second},
	}
	listeners := []net.Listener{ul, al}

	if s.cfg.Listen != "" {
		host, _, err := net.SplitHostPort(s.cfg.Listen)
		if ip := net.ParseIP(host); err != nil || ip == nil || !ip.IsLoopback() {
			ul.Close()
			al.Close()
			return fmt.Errorf("listen must be a loopback address such as 127.0.0.1:8765, not %q", s.cfg.Listen)
		}
		secret, err := os.ReadFile(filepath.Join(s.dir, TokenFile))
		if err != nil || len(strings.TrimSpace(string(secret))) < 32 {
			ul.Close()
			al.Close()
			return fmt.Errorf("%s is missing or too short; a network listener needs it", TokenFile)
		}
		tl, err := net.Listen("tcp", s.cfg.Listen)
		if err != nil {
			ul.Close()
			al.Close()
			return err
		}
		want := []byte("Bearer " + strings.TrimSpace(string(secret)))
		mux := http.NewServeMux()
		mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
			// A web page in a browser on this machine must not be able to
			// reach the broker. Browsers send Origin; real MCP clients either
			// do not, or send a local one.
			if o := r.Header.Get("Origin"); o != "" {
				local := false
				if u, err := url.Parse(o); err == nil {
					ip := net.ParseIP(u.Hostname())
					local = u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
				}
				if !local {
					http.Error(w, "forbidden origin", http.StatusForbidden)
					return
				}
			}
			if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
				w.Header().Set("WWW-Authenticate", "Bearer")
				http.Error(w, "missing or wrong token", http.StatusUnauthorized)
				return
			}
			if r.Method != http.MethodPost {
				// No server-initiated messages, so there is no stream to open.
				w.Header().Set("Allow", "POST")
				http.Error(w, "this server answers POST only", http.StatusMethodNotAllowed)
				return
			}
			s.mcpHTTP(w, r)
		})
		servers = append(servers, &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second})
		listeners = append(listeners, tl)
	}

	errs := make(chan error, len(servers))
	for i := range servers {
		go func() { errs <- servers[i].Serve(listeners[i]) }()
	}
	if ready != nil {
		close(ready)
	}
	select {
	case <-ctx.Done():
		err = nil
	case err = <-errs:
	}
	stop, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(stop)
	}
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// listen opens one of the two sockets, usable by the service's account and,
// if group is set, by that group.
func (s *Service) listen(name, group string) (net.Listener, error) {
	sock := filepath.Join(s.dir, name)
	if c, err := net.DialTimeout("unix", sock, time.Second); err == nil {
		c.Close()
		return nil, fmt.Errorf("another trustcore-broker is already serving %s", s.dir)
	}
	_ = os.Remove(sock)
	l, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	mode := os.FileMode(0o600)
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			l.Close()
			return nil, err
		}
		gid, _ := strconv.Atoi(g.Gid)
		if err := os.Chown(sock, -1, gid); err != nil {
			l.Close()
			return nil, fmt.Errorf("cannot give %s to the group %s (is the service's account a member?): %w", name, group, err)
		}
		mode = 0o660
	}
	if err := os.Chmod(sock, mode); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

// mcpHTTP serves the MCP "streamable HTTP" transport in its simplest form:
// each POST carries one JSON-RPC message, or a batch, and gets a JSON answer.
func (s *Service) mcpHTTP(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return
	}
	var out []byte
	if trimmed := strings.TrimSpace(string(body)); strings.HasPrefix(trimmed, "[") {
		var batch []json.RawMessage
		if json.Unmarshal(body, &batch) != nil || len(batch) == 0 {
			out = s.HandleMCP(r.Context(), []byte("null"))
		} else {
			var answers []json.RawMessage
			for _, m := range batch {
				if a := s.HandleMCP(r.Context(), m); a != nil {
					answers = append(answers, a)
				}
			}
			if answers != nil {
				out, _ = json.Marshal(answers)
			}
		}
	} else {
		out = s.HandleMCP(r.Context(), body)
	}
	if out == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(out)
}

// who names the person behind a control request: the account the kernel
// reports where that is available, otherwise the name the client sent.
func who(r *http.Request) string {
	if c, ok := r.Context().Value(connKey{}).(net.Conn); ok {
		if name, ok := peerName(c); ok {
			return name
		}
	}
	return r.Header.Get("X-Trustcore-User")
}

func send(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, err error) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusConflict)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
}

func receive(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{"error": "bad request: " + err.Error()})
		return false
	}
	return true
}

// Client talks to a running service over its sockets.
type Client struct {
	User   string // sent as the caller's name; used only where the kernel cannot say who is calling
	people *http.Client
	agent  *http.Client
}

func over(sock string) *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		}}}
}

// Dial returns a client for the service whose state directory is dir.
func Dial(dir, user string) *Client {
	return &Client{User: user, people: over(filepath.Join(dir, SocketFile)), agent: over(filepath.Join(dir, AgentSocketFile))}
}

// Do sends one request. in may be nil. out receives the answer.
func (c *Client) Do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = strings.NewReader(string(data))
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://trustcore"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-Trustcore-User", c.User)
	res, err := c.people.Do(req)
	if err != nil {
		return fmt.Errorf("cannot reach the service (is \"trustcore-broker serve\" running, and may you use its socket?): %w", err)
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var p struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &p) == nil && p.Error != "" {
			return errors.New(p.Error)
		}
		return fmt.Errorf("the service answered %s", res.Status)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

// MCP sends one MCP message over the agent socket and returns the answer,
// or nil when there is none. It is what the stdio bridge uses.
func (c *Client) MCP(ctx context.Context, message []byte) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://trustcore/mcp", strings.NewReader(string(message)))
	if err != nil {
		return nil, err
	}
	res, err := c.agent.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusAccepted {
		return nil, nil
	}
	return io.ReadAll(io.LimitReader(res.Body, maxBody))
}
