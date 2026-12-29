// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package journal

import "testing"

func TestVisible(t *testing.T) {
	for in, want := range map[string]string{
		"/Notes/Größe 東京.md":   "/Notes/Größe 東京.md",
		"a\nb\tc":              `a\u{A}b\u{9}c`,
		"\x1b[2K":              `\u{1B}[2K`,
		"invoice\u202egpj.exe": `invoice\u{202E}gpj.exe`,
		"a\u00a0\u200b\u009b":  `a\u{A0}\u{200B}\u{9B}`,
		"bad \xff byte":        `bad ` + "\ufffd" + ` byte`,
		"":                     "",
	} {
		if got := Visible(in); got != want {
			t.Errorf("Visible(%q) = %q, want %q", in, got, want)
		}
	}
	if got := VisibleText("a\nb\tc\u202e"); got != "a\nb\tc"+`\u{202E}` {
		t.Errorf("%q", got)
	}
}
