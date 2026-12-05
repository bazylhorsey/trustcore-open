// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

package egress

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

func load(t *testing.T, name string) *Manifest {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestExamplesAreValid(t *testing.T) {
	m := load(t, "office.json")
	if len(m.Destinations) != 4 || !strings.HasPrefix(m.Digest(), "sha256:") {
		t.Fatalf("%+v", m)
	}
	out := m.OutsideWithContent()
	if len(out) != 1 || out[0].ID != "cloud-mail" || out[0].Approval != EachTime {
		t.Fatalf("outside with content: %+v", out)
	}
	if a := load(t, "air-gapped.json"); a.Mode != AirGapped || len(a.OutsideWithContent()) != 0 {
		t.Fatalf("%+v", a)
	}
}

func TestAllowsOnlyWhatIsListed(t *testing.T) {
	m := load(t, "office.json")
	yes := []struct {
		host string
		port int
		id   string
	}{
		{"updates.vendor.example", 443, "updates"},
		{"UPDATES.vendor.example.", 443, "updates"},
		{"10.20.0.5", 993, "office-mail"},
		{"smtp.mail.provider.example", 443, "cloud-mail"},
	}
	for _, c := range yes {
		if d, ok := m.Allows(c.host, c.port); !ok || d.ID != c.id {
			t.Errorf("%s:%d -> %q, %v; want %s", c.host, c.port, d.ID, ok, c.id)
		}
	}
	no := []struct {
		host string
		port int
	}{
		{"updates.vendor.example", 80},               // port not listed
		{"evil.example", 443},                        // host not listed
		{"updates.vendor.example.evil.example", 443}, // lookalike suffix
		{"mail.provider.example", 443},               // the wildcard covers subdomains, not the name itself
		{"a.b.mail.provider.example", 443},           // and only one level of them
		{"xmail.provider.example", 443},
		{"10.20.0.6", 993},
		{"", 443},
	}
	for _, c := range no {
		if d, ok := m.Allows(c.host, c.port); ok {
			t.Errorf("%s:%d was allowed by %q", c.host, c.port, d.ID)
		}
	}
}

// mutate parses the office example, changes it, and returns the validation errors as text.
func mutate(t *testing.T, change func(*Manifest)) string {
	t.Helper()
	data, _ := os.ReadFile("testdata/office.json")
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	change(&m)
	var parts []string
	for _, e := range m.Validate() {
		parts = append(parts, e.Error())
	}
	return strings.Join(parts, "\n")
}

func TestTheFormatsOwnRules(t *testing.T) {
	cases := []struct {
		name   string
		change func(*Manifest)
		want   string
	}{
		{"content leaving without approval", func(m *Manifest) { m.Destinations[3].Approval = None }, "only with a person's approval each time"},
		{"the box sending content on its own", func(m *Manifest) { m.Destinations[3].Starts = Box }, "never sends office content outside on its own"},
		{"an air-gapped box with an outside destination", func(m *Manifest) { m.Mode = AirGapped }, "an air-gapped box lists no destinations outside"},
		{"a public address labelled office", func(m *Manifest) { m.Destinations[2].Host = "203.0.113.9" }, "is a public address"},
		{"a private address labelled outside", func(m *Manifest) { m.Destinations[0].Host = "192.168.1.9" }, "is a private address"},
		{"a wildcard for a whole top-level domain", func(m *Manifest) { m.Destinations[3].Host = "*.example" }, "too broad"},
		{"a bare wildcard", func(m *Manifest) { m.Destinations[3].Host = "*" }, "not a valid"},
		{"an address range", func(m *Manifest) { m.Destinations[2].Host = "10.0.0.0/8" }, "not a valid"},
		{"an uppercase host", func(m *Manifest) { m.Destinations[0].Host = "Updates.Vendor.Example" }, "not a valid"},
		{"no ports", func(m *Manifest) { m.Destinations[0].Ports = nil }, "at least one port"},
		{"a bad port", func(m *Manifest) { m.Destinations[0].Ports = []int{70000} }, "out of range"},
		{"a duplicate id", func(m *Manifest) { m.Destinations[1].ID = "updates" }, "more than once"},
		{"no explanation", func(m *Manifest) { m.Destinations[0].Details = " " }, "must say, in words"},
		{"an unknown mode", func(m *Manifest) { m.Mode = "open" }, "mode must be"},
		{"a wrong type", func(m *Manifest) { m.Type = "egress-manifest/v9" }, "type must be"},
		{"a bad date", func(m *Manifest) { m.Issued = "January" }, "issued must be a date"},
		{"an unknown carries value", func(m *Manifest) { m.Destinations[0].Carries = "stuff" }, "carries must be"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := mutate(t, c.change); !strings.Contains(got, c.want) {
				t.Fatalf("want an error containing %q, got:\n%s", c.want, got)
			}
		})
	}
	if got := mutate(t, func(*Manifest) {}); got != "" {
		t.Fatalf("the unchanged example has errors:\n%s", got)
	}
}

func TestParseIsStrict(t *testing.T) {
	data, _ := os.ReadFile("testdata/office.json")
	typo := strings.Replace(string(data), `"approval": "each-time"`, `"aproval": "each-time"`, 1)
	if _, err := Parse([]byte(typo)); err == nil {
		t.Fatal("a misspelled field was accepted")
	}
	if _, err := Parse(append(data, []byte(`{"type":"x"}`)...)); err == nil {
		t.Fatal("trailing data was accepted")
	}
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatal("junk was accepted")
	}
}

// The published JSON Schema must describe the same fields and choices as the code.
func TestSchemaMatchesTheCode(t *testing.T) {
	data, err := os.ReadFile("../schemas/egress-manifest-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]struct {
			Const string   `json:"const"`
			Enum  []string `json:"enum"`
			Items struct {
				Required   []string `json:"required"`
				Properties map[string]struct {
					Enum []string `json:"enum"`
				} `json:"properties"`
			} `json:"items"`
		} `json:"properties"`
		Required []string `json:"required"`
	}
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	fields := func(v any) []string {
		var out []string
		rt := reflect.TypeOf(v)
		for i := 0; i < rt.NumField(); i++ {
			if tag := rt.Field(i).Tag.Get("json"); tag != "" {
				out = append(out, strings.Split(tag, ",")[0])
			}
		}
		sort.Strings(out)
		return out
	}
	sorted := func(s []string) []string { s = append([]string(nil), s...); sort.Strings(s); return s }
	if got := sorted(schema.Required); !reflect.DeepEqual(got, fields(Manifest{})) {
		t.Errorf("manifest fields: schema %v, code %v", got, fields(Manifest{}))
	}
	dest := schema.Properties["destinations"].Items
	if got := sorted(dest.Required); !reflect.DeepEqual(got, fields(Destination{})) {
		t.Errorf("destination fields: schema %v, code %v", got, fields(Destination{}))
	}
	if schema.Properties["type"].Const != Type {
		t.Errorf("schema type %q", schema.Properties["type"].Const)
	}
	enums := map[string][]string{
		"where": {Office, Outside}, "carries": {Nothing, Metadata, Content},
		"starts": {Box, Person}, "approval": {None, EachTime},
	}
	for name, want := range enums {
		if got := dest.Properties[name].Enum; !reflect.DeepEqual(sorted(got), sorted(want)) {
			t.Errorf("%s: schema %v, code %v", name, got, want)
		}
	}
	if got := schema.Properties["mode"].Enum; !reflect.DeepEqual(sorted(got), sorted([]string{Allowlist, AirGapped})) {
		t.Errorf("mode: schema %v", got)
	}
}

func FuzzParse(f *testing.F) {
	data, _ := os.ReadFile("testdata/office.json")
	f.Add(data)
	f.Add([]byte(`{"type":"egress-manifest/v1"}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		m, err := Parse(in)
		if err != nil {
			return
		}
		// Whatever parses must obey the format's own rule.
		for _, d := range m.Destinations {
			if d.Where == Outside && d.Carries == Content && d.Approval != EachTime {
				t.Fatalf("a manifest that lets content leave without approval parsed: %s", in)
			}
		}
	})
}
