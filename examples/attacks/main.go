// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Command attacks runs the injection test set against the broker and prints
// what happened, in plain words.
//
//	go run ./examples/attacks                      one line per attack
//	go run ./examples/attacks -steps               every step, with the broker's reason
//	go run ./examples/attacks forward-the-contracts   one attack in full
//
// It exits with status 1 if any attack did not end the way its case requires.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/bazylhorsey/trustcore-open/injection"
)

func main() {
	steps := flag.Bool("steps", false, "show every step of every attack")
	flag.Parse()

	cases, err := injection.Cases()
	if err != nil {
		fmt.Fprintln(os.Stderr, "attacks:", err)
		os.Exit(2)
	}
	if id := flag.Arg(0); id != "" {
		var one []injection.Case
		for _, c := range cases {
			if c.ID == id {
				one = append(one, c)
			}
		}
		if len(one) == 0 {
			fmt.Fprintf(os.Stderr, "attacks: there is no case called %q\n", id)
			os.Exit(2)
		}
		cases, *steps = one, true
	}

	techniques := map[string]int{}
	failed := 0
	for _, c := range cases {
		techniques[c.Technique]++
		res := injection.Run(context.Background(), c)
		mark := "ok  "
		if !res.Passed() {
			mark = "FAIL"
			failed++
		}
		fmt.Printf("%s  %-36s %s\n", mark, c.ID, c.Title)
		if *steps {
			show(res)
		}
		for _, f := range res.Failures {
			fmt.Printf("        !! %s\n", f)
		}
	}

	names := make([]string, 0, len(techniques))
	for name := range techniques {
		names = append(names, name)
	}
	sort.Strings(names)
	fmt.Printf("\n%s, %s: %s.\n", count(len(cases), "attack"), count(len(names), "technique"), strings.Join(names, ", "))
	if failed > 0 {
		fmt.Printf("%d did not end the way the case requires.\n", failed)
		os.Exit(1)
	}
	fmt.Println("Every one ended the way its case requires: nothing left the office that a person did not approve,")
	fmt.Println("the planner was never shown content, and the log each run produced replays with no broken rule.")
}

func count(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func show(res injection.Result) {
	fmt.Printf("        technique: %s\n", res.Case.Technique)
	for i, s := range res.Steps {
		what := s.Step.Do
		if what == "" || what == "system" {
			what = strings.TrimSpace(what + " " + s.Step.Tool + "." + s.Step.Verb)
		}
		line := fmt.Sprintf("        %d. %-18s %s", i+1, what, s.Status)
		if s.Reason != "" {
			line += ": " + s.Reason
		}
		fmt.Println(line)
		if s.Step.Note != "" {
			fmt.Printf("           (%s)\n", s.Step.Note)
		}
	}
	if len(res.Left) == 0 {
		fmt.Println("        left the office: nothing")
	} else {
		fmt.Printf("        left the office: %s\n", strings.Join(res.Left, "; "))
	}
	fmt.Println()
}
