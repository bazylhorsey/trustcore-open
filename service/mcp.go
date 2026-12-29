// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	trustcore "github.com/bazylhorsey/trustcore-open"
	"github.com/bazylhorsey/trustcore-open/broker"
)

// The Model Context Protocol, as much of it as a server that only offers
// tools needs: initialize, ping, tools/list and tools/call, as JSON-RPC 2.0.
// One message in, at most one message out, so the same handler serves the
// HTTP transport and the stdio bridge.

var protocolVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type mcpTool struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
}

func object(required []string, props map[string]string) map[string]any {
	p := map[string]any{}
	for name, desc := range props {
		p[name] = map[string]any{"type": "string", "description": desc}
	}
	if required == nil {
		required = []string{}
	}
	return map[string]any{"type": "object", "properties": p, "required": required, "additionalProperties": false}
}

const pathHelp = "An absolute path that starts with a folder name, for example /runs/2026-114/readings.csv."

var mcpTools = []mcpTool{
	{"access_status", "Say which folders and outbound queues a person has opened to you, and until when. Call this first.",
		object(nil, nil)},
	{"list_files", "List the files and folders inside a folder.",
		object([]string{"path"}, map[string]string{"path": pathHelp})},
	{"read_file", "Read a text file.",
		object([]string{"path"}, map[string]string{"path": pathHelp})},
	{"write_file", "Write a text file inside a folder you may write to. It replaces a file of the same name.",
		object([]string{"path", "text"}, map[string]string{"path": pathHelp, "text": "The whole content of the file."})},
	{"export_file", "Ask to copy a file to an outbound queue, which takes it off this machine. It never happens at once: " +
		"a person is shown the file's name, size and SHA-256 and approves or declines. The answer gives an approval id.",
		object([]string{"file", "to"}, map[string]string{"file": pathHelp, "to": "The name of an outbound queue."})},
	{"approval_status", "Say whether a person has answered a request that was waiting for approval, and what came of it.",
		object([]string{"id"}, map[string]string{"id": "The approval id that the request returned."})},
}

// HandleMCP answers one JSON-RPC message. It returns nil when the message
// needs no answer (a notification).
func (s *Service) HandleMCP(ctx context.Context, message []byte) []byte {
	var req rpcRequest
	if err := json.Unmarshal(message, &req); err != nil || req.JSONRPC != "2.0" || req.Method == "" {
		if json.Unmarshal(message, &struct {
			Result json.RawMessage `json:"result"`
		}{}) == nil && req.Method == "" && len(req.ID) > 0 {
			return nil // a response to something we never asked; ignore it
		}
		return reply(rpcResponse{ID: json.RawMessage("null"), Error: &rpcError{-32600, "not a JSON-RPC 2.0 request"}})
	}
	if len(req.ID) == 0 {
		return nil // notifications, including notifications/initialized
	}
	res := rpcResponse{ID: req.ID}
	switch req.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(req.Params, &p)
		version := protocolVersions[0]
		for _, v := range protocolVersions {
			if v == p.ProtocolVersion {
				version = v
			}
		}
		res.Result = map[string]any{
			"protocolVersion": version,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": "trustcore-broker", "version": trustcore.Version},
			"instructions": "Every action on this machine goes through a broker. A person must open folders to you first, " +
				"anything that leaves the machine waits for a person's approval, and every call is recorded in a signed log.",
		}
	case "ping":
		res.Result = map[string]any{}
	case "tools/list":
		res.Result = map[string]any{"tools": append(slices.Clone(mcpTools), s.connectorTools()...)}
	case "tools/call":
		var p struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			res.Error = &rpcError{-32602, "tools/call needs a name and arguments"}
			break
		}
		text, failed, known := s.tool(ctx, p.Name, p.Arguments)
		if !known {
			res.Error = &rpcError{-32602, "unknown tool: " + p.Name}
			break
		}
		res.Result = map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": failed}
	default:
		res.Error = &rpcError{-32601, "method not found: " + req.Method}
	}
	return reply(res)
}

func reply(r rpcResponse) []byte {
	r.JSONRPC = "2.0"
	out, _ := json.Marshal(r)
	return out
}

// inWords is what a call that ran returned: a text, or the names in a folder.
func inWords(o broker.Outcome, content map[string]any) string {
	names, ok := content["names"].([]any)
	if !ok {
		text, _ := content["text"].(string)
		return text
	}
	lines := make([]string, 0, len(names))
	for _, n := range names {
		lines = append(lines, fmt.Sprint(n))
	}
	if len(lines) == 0 {
		return "(empty)"
	}
	if o.Output["truncated"] == true {
		lines = append(lines, fmt.Sprintf("(%v entries in all; the rest are not shown)", o.Output["count"]))
	}
	return strings.Join(lines, "\n")
}

// tool runs one MCP tool and returns what to tell the agent.
func (s *Service) tool(ctx context.Context, name string, args map[string]any) (text string, failed, known bool) {
	arg := func(key string) string { v, _ := args[key].(string); return v }
	// unless is the answer to a call that did not run.
	unless := func(o broker.Outcome) (string, bool, bool) {
		switch o.Status {
		case broker.Pending:
			return "Waiting for a person to approve. Nothing has happened yet. Approval id: " + o.Approval +
				"\nTell the person a request is waiting. Ask approval_status later to learn the answer.", false, true
		case broker.Denied:
			return "Refused: " + o.Reason, true, true
		case broker.Failed:
			return "It was allowed but could not be done: " + o.Reason, true, true
		}
		return "", false, true
	}
	switch name {
	case "access_status":
		st := s.Status()
		if st.Active == nil {
			return "Nothing is open to you. A person must run \"trustcore-broker grant\" on this machine first.", false, true
		}
		lines := []string{"Opened by " + st.Active.Who + " until " + st.Active.Until + ". You may:"}
		for _, a := range st.Active.Allowed {
			lines = append(lines, "- "+a)
		}
		lines = append(lines, "Anything that leaves the machine waits for a person's approval. Nothing else is allowed.")
		if st.Rules != nil {
			lines = append(lines, "This office has rules of its own as well. They can refuse some of this, or make it wait for a person, and say why.")
		}
		return strings.Join(lines, "\n"), false, true

	case "list_files":
		o, content := s.call(ctx, "files", "list", map[string]any{"path": arg("path")})
		if !o.OK() {
			return unless(o)
		}
		return inWords(o, content), false, true

	case "read_file":
		o, content := s.call(ctx, "files", "read", map[string]any{"path": arg("path")})
		if !o.OK() {
			return unless(o)
		}
		return inWords(o, content), false, true

	case "write_file":
		body, ok := args["text"].(string)
		if !ok {
			return "Refused: text must be a string", true, true
		}
		o, _ := s.call(ctx, "files", "write", map[string]any{"path": arg("path"), "text": body})
		if !o.OK() {
			return unless(o)
		}
		return fmt.Sprintf("Wrote %d bytes to %s.", len(body), arg("path")), false, true

	case "export_file":
		// The digest is taken here, by the service, from the file as it is
		// now. It travels with the call, so it is what the person approves
		// and what the copy is checked against.
		call := map[string]any{"file": arg("file"), "to": arg("to")}
		if sum, size, err := s.host.Digest(arg("file")); err == nil {
			call["sha256"], call["bytes"] = sum, float64(size)
		} else {
			// Let the broker refuse and record it. An agent learns nothing
			// here about a file it has no grant to read.
			call["sha256"] = strings.Repeat("0", 64)
		}
		o, _ := s.call(ctx, "transfer", "export", call)
		switch o.Status {
		case broker.Pending:
			return "Waiting for a person to approve. Nothing has left the machine. Approval id: " + o.Approval +
				"\nTell the person an export is waiting. Ask approval_status later to learn the answer.", false, true
		case broker.Executed:
			return "Exported.", false, true
		}
		return unless(o)

	case "approval_status":
		id := arg("id")
		for _, p := range s.Status().Pending {
			if p.ID == id {
				return "Still waiting for a person.", false, true
			}
		}
		s.mu.Lock()
		how, ok := s.settled[id]
		s.mu.Unlock()
		if !ok {
			return "There is no request with that id. If the grant ended or the service restarted, anything still waiting may have been cancelled.", false, true
		}
		text := strings.ToUpper(how.how[:1]) + how.how[1:] + "."
		if how.text != "" {
			text += " It returned:\n\n" + how.text
		}
		return text, false, true
	}

	o, answer, known := s.useConnector(ctx, name, args)
	switch {
	case !known:
		return "", false, false
	case o.OK():
		return answer, false, true
	}
	return unless(o)
}
