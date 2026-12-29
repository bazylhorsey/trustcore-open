// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package officerules

import (
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/bazylhorsey/trustcore-open/policy"
	"github.com/bazylhorsey/trustcore-open/token"
)

// facts are what a rule can ask about a call, as context.NAME.
var facts = []string{"tool", "verb", "resource", "args", "from_content", "now", "hour", "weekday"}

// kinds says what each of Cedar's variables is here.
var kinds = map[string]string{"principal": person, "action": action, "resource": resource}

// named is what a rule names.
type named struct {
	actions   []string // TOOL.VERB, without the groups
	resources []string
	exact     []string // the resources it compares with ==, which leaves out what is in them
	tools     []string // what it compares context.tool with
	verbs     []string // and context.verb
}

var weekdays = []string{"monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"}

func (n *named) add(list *[]string, s string) {
	if !slices.Contains(*list, s) {
		*list = append(*list, s)
	}
}

// group reports whether an action's name stands for all actions with one
// effect.
func group(id string) bool { return policy.Effect(id).Valid() }

// readNames walks a rule in Cedar's JSON form, collects the names in it and
// returns an error for what could not match on any machine. It is a check for
// mistakes, not a proof: a rule can still be written so that it never applies.
func readNames(raw []byte) (named, error) {
	var n named
	var rule struct {
		Principal, Action, Resource map[string]any
		Conditions                  []any
	}
	if err := json.Unmarshal(raw, &rule); err != nil {
		return n, err
	}
	for i, scope := range []map[string]any{rule.Principal, rule.Action, rule.Resource} {
		variable := []string{"principal", "action", "resource"}[i]
		op, _ := scope["op"].(string)
		list, _ := scope["entities"].([]any)
		if e := scope["entity"]; e != nil {
			list = append(list, e)
		}
		if in, ok := scope["in"].(map[string]any); ok {
			list = append(list, in["entity"])
		}
		if t, ok := scope["entity_type"].(string); ok && t != kinds[variable] {
			return n, fmt.Errorf("%s is always a %s, never a %s", variable, kinds[variable], t)
		}
		for _, e := range list {
			if err := n.entity(e, variable, op); err != nil {
				return n, err
			}
		}
	}
	return n, n.walk(rule.Conditions)
}

// entity takes in one name, such as Action::"files.read". variable and op
// say what it is compared with and how, where that is known.
func (n *named) entity(e any, variable, op string) error {
	m, _ := e.(map[string]any)
	kind, _ := m["type"].(string)
	id, _ := m["id"].(string)
	if want := kinds[variable]; want != "" && kind != want {
		return fmt.Errorf("%s is always a %s, never a %s", variable, want, kind)
	}
	switch kind {
	case person:
	case action:
		if group(id) {
			if op == "==" || op == "!=" {
				return fmt.Errorf(`write "action in Action::%q": it stands for a group of actions, not for one`, id)
			}
			return nil
		}
		if tool, verb, ok := strings.Cut(id, "."); !ok || tool == "" || verb == "" {
			return fmt.Errorf(`there is no Action::%q: an action is "read", "write", "send", or one tool's verb, such as "files.read"`, id)
		}
		n.add(&n.actions, id)
	case resource:
		if err := token.ValidResource(id); err != nil {
			return err
		}
		if canon(id) != id {
			return fmt.Errorf("write Resource::%q as Resource::%q", id, canon(id))
		}
		n.add(&n.resources, id)
		if op == "==" || op == "!=" {
			n.add(&n.exact, id)
		}
	default:
		return fmt.Errorf("there is no %s here; a rule can name a Person, an Action or a Resource", kind)
	}
	return nil
}

// walk goes through an expression.
func (n *named) walk(node any) error {
	switch x := node.(type) {
	case []any:
		for _, e := range x {
			if err := n.walk(e); err != nil {
				return err
			}
		}
	case map[string]any:
		if e, ok := x["__entity"]; ok {
			return n.entity(e, "", "")
		}
		ops := make([]string, 0, len(x))
		for op := range x {
			ops = append(ops, op)
		}
		sort.Strings(ops) // so that the same mistake is always reported the same way
		for _, op := range ops {
			if err := n.operator(op, x[op]); err != nil {
				return err
			}
			if err := n.walk(x[op]); err != nil {
				return err
			}
		}
	}
	return nil
}

// operator checks one operation of an expression against what the variables
// are here.
func (n *named) operator(op string, body any) error {
	m, _ := body.(map[string]any)
	left := variable(m["left"])
	switch op {
	case ".", "has":
		attr, _ := m["attr"].(string)
		switch {
		case left == "context" && !slices.Contains(facts, attr):
			return fmt.Errorf("there is no context.%s; a rule can ask about context.%s", attr, strings.Join(facts, ", context."))
		case kinds[left] != "":
			return fmt.Errorf("%s has nothing called %s; what there is to ask about is in context", left, attr)
		}
	case "hasTag", "getTag":
		return fmt.Errorf("nothing here has tags")
	case "is":
		kind, _ := m["entity_type"].(string)
		if want := kinds[left]; want != "" && kind != want {
			return fmt.Errorf("%s is always a %s, never a %s", left, want, kind)
		}
	case "==", "!=", "in", "contains":
		for _, side := range [][2]any{{m["left"], m["right"]}, {m["right"], m["left"]}} {
			if v := variable(side[0]); kinds[v] != "" {
				for _, e := range literals(side[1]) {
					e, _ := e.(map[string]any)
					if err := n.entity(e["__entity"], v, op); err != nil {
						return err
					}
				}
			}
			if err := n.fact(side[0], side[1]); err != nil {
				return err
			}
		}
	}
	return nil
}

// fact takes in the words a rule compares context.tool, context.verb or
// context.weekday with.
func (n *named) fact(node, with any) error {
	m, _ := node.(map[string]any)
	m, _ = m["."].(map[string]any)
	if variable(m["left"]) != "context" {
		return nil
	}
	for _, v := range literals(with) {
		word, ok := v.(string)
		if !ok {
			continue
		}
		switch m["attr"] {
		case "weekday":
			if !slices.Contains(weekdays, word) {
				return fmt.Errorf("context.weekday is never %q; it is one of %s", word, strings.Join(weekdays, ", "))
			}
		case "tool":
			n.add(&n.tools, word)
		case "verb":
			n.add(&n.verbs, word)
		}
	}
	return nil
}

// variable returns the name of a variable, or "" for any other expression.
func variable(node any) string {
	m, _ := node.(map[string]any)
	name, _ := m["Var"].(string)
	return name
}

// literals returns the values written out in an expression that is one value
// or a list of them.
func literals(node any) []any {
	m, _ := node.(map[string]any)
	if v, ok := m["Value"]; ok {
		return []any{v}
	}
	var out []any
	if list, ok := m["Set"].([]any); ok {
		for _, e := range list {
			out = append(out, literals(e)...)
		}
	}
	return out
}

// Machine is what one machine has, for Notes.
type Machine struct {
	Actions   []string // every action there is, as TOOL.VERB
	Resources []string // every resource there is, or what they are all in
}

// Notes says, in plain words, which rules name something the machine does
// not have, and which look as if they cover less than was meant. Such a rule
// is not wrong, for it may be written for several machines, but on this one it
// does nothing, and a misspelling looks just the same.
func (r *Rules) Notes(m Machine) []string {
	var out []string
	for _, rule := range r.list {
		note := func(format string, a ...any) {
			out = append(out, fmt.Sprintf("rule %s, on line %d, ", rule, rule.Line)+fmt.Sprintf(format, a...))
		}
		for _, a := range rule.names.actions {
			if !slices.Contains(m.Actions, a) {
				note("names the action %s, which nothing on this machine does", a)
			}
		}
		for _, t := range rule.names.tools {
			if !slices.ContainsFunc(m.Actions, func(have string) bool { return strings.HasPrefix(have, t+".") }) {
				note("names the tool %q, which this machine does not have", t)
			}
		}
		for _, v := range rule.names.verbs {
			if !slices.ContainsFunc(m.Actions, func(have string) bool { return strings.HasSuffix(have, "."+v) }) {
				note("names the verb %q, which no tool on this machine has", v)
			}
		}
		for _, res := range rule.names.resources {
			if !slices.ContainsFunc(m.Resources, func(have string) bool { return token.Covers(have, res) || token.Covers(res, have) }) {
				note("names %s, which is nothing on this machine", res)
			}
		}
		for _, res := range rule.names.exact {
			note(`names %s with "==", so it is about that one name and nothing inside it; "in" covers both`, res)
		}
	}
	return out
}
