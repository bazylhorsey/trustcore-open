// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package journal

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Visible returns s with every character that would not show up as itself
// written out as an escape, such as \u{202E}.
//
// An agent chooses the names of the files it writes. People decide by
// reading those names, and later read them again in the log. A name can hold
// characters that move a terminal's cursor, hide text, or make the rest of a
// line run backwards, so that what is read is not what is there. Every
// record holds the name as it was given; anything that shows one to a person
// passes it through here first.
func Visible(s string) string { return visible(s, "") }

// VisibleText is Visible for text that may have several lines: line breaks
// and tabs are left alone. Whoever prints it must make sure that a second
// line cannot pass for something else.
func VisibleText(s string) string { return visible(s, "\n\t") }

func visible(s, keep string) string {
	shown := func(r rune) bool { return unicode.IsPrint(r) || strings.ContainsRune(keep, r) }
	if utf8.ValidString(s) && strings.IndexFunc(s, func(r rune) bool { return !shown(r) }) < 0 {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if shown(r) {
			b.WriteRune(r)
		} else {
			fmt.Fprintf(&b, `\u{%X}`, r)
		}
	}
	return b.String()
}
