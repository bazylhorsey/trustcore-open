// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

// Package screen is the approval screen: a page in a person's own browser
// that shows what an agent is waiting to do, and lets them say yes or no.
//
// It is a different face on the commands "pending", "approve", "decline" and
// "end", and has no more power than they do. The person starts it under
// their own account. It talks to the broker through the same local socket,
// so the operating system decides whether they may answer, and on Linux the
// log records the account the kernel reports. The broker itself gains no
// network listener and no new way in.
//
// The page is served on this machine only, on a loopback address. Every
// other program and account on the machine can reach such an address, the
// agent's included, so being able to connect counts for nothing. Each
// request for data or for a decision must carry a code that is printed once,
// in the person's own terminal. The code is never part of a web address and
// never on a command line, because other accounts can read both.
package screen

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"

	"github.com/bazylhorsey/trustcore-open/journal"
	"github.com/bazylhorsey/trustcore-open/service"
)

//go:embed page
var page embed.FS

// Caller is the part of service.Client the screen uses.
type Caller interface {
	Do(ctx context.Context, method, path string, in, out any) error
}

// NewCode returns a fresh code for one run of the screen: fifteen characters
// in three groups, about 74 random bits, with no letters that look like digits.
func NewCode() string {
	const letters = "abcdefghjkmnpqrstuvwxyz23456789-" // 32 symbols; the last is skipped
	raw := make([]byte, 0, 15)
	buf := make([]byte, 1)
	for len(raw) < 15 {
		if _, err := rand.Read(buf); err != nil {
			panic(err)
		}
		if c := letters[buf[0]&31]; c != '-' {
			raw = append(raw, c)
		}
	}
	return string(raw[:5]) + "-" + string(raw[5:10]) + "-" + string(raw[10:])
}

// tidy undoes what copying and typing do to a code.
func tidy(code string) string {
	return strings.ToLower(strings.Join(strings.FieldsFunc(code, func(r rune) bool { return r == '-' || r == ' ' }), ""))
}

// Handler serves the screen. Each request for anything but the empty page
// must carry code.
func Handler(c Caller, code string) http.Handler {
	want := []byte(tidy(code))
	mux := http.NewServeMux()

	// The page itself holds nothing: no names, no state, no code.
	for path, file := range map[string][2]string{
		"GET /{$}":      {"page/index.html", "text/html; charset=utf-8"},
		"GET /page.css": {"page/page.css", "text/css; charset=utf-8"},
		"GET /page.js":  {"page/page.js", "text/javascript; charset=utf-8"},
	} {
		body, err := page.ReadFile(file[0])
		if err != nil {
			panic(err)
		}
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", file[1])
			w.Write(body)
		})
	}

	// guarded is for everything else. The code travels in a header that no
	// other web page can make a browser send here.
	guarded := func(path string, h http.HandlerFunc) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || subtle.ConstantTimeCompare([]byte(tidy(got)), want) != 1 {
				fail(w, http.StatusUnauthorized, "That is not the code in the terminal.")
				return
			}
			h(w, r)
		})
	}
	guarded("GET /state", func(w http.ResponseWriter, r *http.Request) {
		var st service.Status
		if err := c.Do(r.Context(), "GET", "/status", nil, &st); err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		reply(w, http.StatusOK, st.Visible())
	})
	answer := func(command string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			// Only the id is passed on. What runs is what the broker stored
			// when the agent asked, which is what the page showed.
			var in struct {
				ID string `json:"id"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil || in.ID == "" {
				fail(w, http.StatusBadRequest, "The request named nothing to answer.")
				return
			}
			var out service.Answer
			if err := c.Do(r.Context(), "POST", command, in, &out); err != nil {
				fail(w, http.StatusBadGateway, err.Error())
				return
			}
			out.Reason = journal.Visible(out.Reason)
			reply(w, http.StatusOK, out)
		}
	}
	guarded("POST /approve", answer("/approve"))
	guarded("POST /decline", answer("/decline"))
	guarded("POST /end", func(w http.ResponseWriter, r *http.Request) {
		var out service.Ended
		if err := c.Do(r.Context(), "POST", "/end", nil, &out); err != nil {
			fail(w, http.StatusBadGateway, err.Error())
			return
		}
		out.Receipt = journal.Visible(out.Receipt)
		reply(w, http.StatusOK, out)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		// The page may load its own two files and call its own address, and
		// nothing else. It may not be put in a frame, where another page
		// could trick a person into clicking it.
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "+
			"base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		// A web page elsewhere can point a name it owns at this address and
		// have the browser treat the two as one site. Answer only to the
		// address itself.
		if !local(r.Host) {
			http.Error(w, "this page answers to its own address only", http.StatusForbidden)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// local reports whether a Host header names this machine. The port may
// differ, so that the page works through a forwarded port.
func local(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = strings.Trim(hostport, "[]")
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, why string) {
	reply(w, code, map[string]string{"error": journal.Visible(why)})
}
