// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// Package egress defines the egress manifest: the published list of every
// place a box is allowed to connect to, what goes there and why.
//
// "Nothing leaves your network" is only checkable if the exceptions are
// written down. A box needs a few: software updates, the clock, perhaps the
// office's own mail service. The manifest lists each one in plain words.
// Anything not listed is denied.
//
// The format carries one rule of its own: a destination outside the office
// that receives office content must require a person's approval each time.
// A manifest that says otherwise does not validate.
//
// This package describes and checks a manifest. Enforcing it on the network
// is the job of the gateway on the box, which is not part of this release.
package egress

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// Type identifies version 1 of the manifest format.
const Type = "egress-manifest/v1"

// Modes.
const (
	Allowlist = "allowlist"  // only the listed destinations are reachable
	AirGapped = "air-gapped" // nothing outside the office is reachable at all
)

// Where a destination is.
const (
	Office  = "office"  // on the office's own network
	Outside = "outside" // anywhere else
)

// What a connection carries.
const (
	Nothing  = "nothing"  // no information about the office or its work
	Metadata = "metadata" // technical facts such as a version number or a box id
	Content  = "content"  // office content: documents, messages, or text derived from them
)

// Who starts a connection.
const (
	Box    = "box"    // the box, on its own schedule
	Person = "person" // only as part of something a person asked for
)

// Approval needed for a connection.
const (
	None     = "none"      // no per-connection approval
	EachTime = "each-time" // a person approves every use
)

// Manifest is the full list of allowed destinations.
type Manifest struct {
	Type         string        `json:"type"`
	Issued       string        `json:"issued"` // date, YYYY-MM-DD
	Mode         string        `json:"mode"`
	Destinations []Destination `json:"destinations"`

	raw []byte
}

// Destination is one place the box may connect to.
type Destination struct {
	ID       string `json:"id"`       // short name, unique in the manifest
	Host     string `json:"host"`     // a DNS name, "*.name" for one level of subdomains, or an IP address
	Ports    []int  `json:"ports"`    // TCP or UDP ports
	Protocol string `json:"protocol"` // for example "https", "ntp", "smtp"
	Where    string `json:"where"`    // office or outside
	Purpose  string `json:"purpose"`  // why the box connects there, in plain words
	Carries  string `json:"carries"`  // nothing, metadata or content
	Details  string `json:"details"`  // exactly what is sent, in plain words
	Starts   string `json:"starts"`   // box or person
	Approval string `json:"approval"` // none or each-time
}

var (
	idRE    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	protoRE = regexp.MustCompile(`^[a-z][a-z0-9+.-]{0,31}$`)
)

func oneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

// validHost reports whether h is an acceptable host, and whether it is an IP address.
func validHost(h string) (ip netip.Addr, isIP bool, err error) {
	if addr, perr := netip.ParseAddr(h); perr == nil {
		return addr, true, nil
	}
	name := h
	if rest, ok := strings.CutPrefix(h, "*."); ok {
		name = rest
		if strings.Count(name, ".") < 1 {
			return ip, false, fmt.Errorf("wildcard %q is too broad: it must cover subdomains of a specific domain", h)
		}
	}
	if len(name) == 0 || len(name) > 253 {
		return ip, false, fmt.Errorf("host %q is not a valid name", h)
	}
	for _, l := range strings.Split(name, ".") {
		if !labelRE.MatchString(l) {
			return ip, false, fmt.Errorf("host %q is not a valid lowercase DNS name, wildcard or IP address", h)
		}
	}
	return ip, false, nil
}

// Validate returns every problem found in the manifest.
func (m *Manifest) Validate() []error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if m.Type != Type {
		bad("type must be %q, not %q", Type, m.Type)
	}
	if !oneOf(m.Mode, Allowlist, AirGapped) {
		bad("mode must be %q or %q, not %q", Allowlist, AirGapped, m.Mode)
	}
	if _, err := time.Parse("2006-01-02", m.Issued); err != nil {
		bad("issued must be a date like 2027-01-15, not %q", m.Issued)
	}
	seen := map[string]bool{}
	for i, d := range m.Destinations {
		who := fmt.Sprintf("destination %d", i+1)
		if idRE.MatchString(d.ID) {
			who = fmt.Sprintf("destination %q", d.ID)
			if seen[d.ID] {
				bad("%s: the id is used more than once", who)
			}
			seen[d.ID] = true
		} else {
			bad("%s: id %q must be lowercase letters, digits and hyphens", who, d.ID)
		}
		ip, isIP, err := validHost(d.Host)
		if err != nil {
			bad("%s: %v", who, err)
		}
		if len(d.Ports) == 0 {
			bad("%s: at least one port is required", who)
		}
		ports := map[int]bool{}
		for _, p := range d.Ports {
			if p < 1 || p > 65535 || ports[p] {
				bad("%s: port %d is out of range or listed twice", who, p)
			}
			ports[p] = true
		}
		if !protoRE.MatchString(d.Protocol) {
			bad("%s: protocol %q must be a lowercase name such as https", who, d.Protocol)
		}
		if !oneOf(d.Where, Office, Outside) {
			bad("%s: where must be %q or %q", who, Office, Outside)
		}
		if !oneOf(d.Carries, Nothing, Metadata, Content) {
			bad("%s: carries must be %q, %q or %q", who, Nothing, Metadata, Content)
		}
		if !oneOf(d.Starts, Box, Person) {
			bad("%s: starts must be %q or %q", who, Box, Person)
		}
		if !oneOf(d.Approval, None, EachTime) {
			bad("%s: approval must be %q or %q", who, None, EachTime)
		}
		if strings.TrimSpace(d.Purpose) == "" || strings.TrimSpace(d.Details) == "" {
			bad("%s: purpose and details must say, in words, why it is there and what is sent", who)
		}
		// The rules the format exists for.
		if d.Where == Outside && d.Carries == Content && d.Approval != EachTime {
			bad("%s: office content may leave the office only with a person's approval each time", who)
		}
		if d.Where == Outside && d.Carries == Content && d.Starts != Person {
			bad("%s: the box never sends office content outside on its own", who)
		}
		if m.Mode == AirGapped && d.Where == Outside {
			bad("%s: an air-gapped box lists no destinations outside the office", who)
		}
		if isIP {
			private := ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast()
			if d.Where == Office && !private {
				bad("%s: %s is a public address, so it is not in the office", who, d.Host)
			}
			if d.Where == Outside && private {
				bad("%s: %s is a private address, so it is not outside the office", who, d.Host)
			}
		}
	}
	return errs
}

// Parse reads and validates a manifest. Unknown fields are an error, so a
// typo cannot silently change what a manifest means.
func Parse(data []byte) (*Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("egress: not a valid manifest: %w", err)
	}
	if dec.More() {
		return nil, errors.New("egress: unexpected data after the manifest")
	}
	if errs := m.Validate(); len(errs) > 0 {
		return nil, fmt.Errorf("egress: the manifest is not valid: %w", errors.Join(errs...))
	}
	m.raw = append([]byte(nil), data...)
	return &m, nil
}

// Digest identifies this exact manifest file. The broker records it when it
// starts and copies it onto receipts, tying each receipt to the list of
// destinations that was in force.
func (m *Manifest) Digest() string {
	sum := sha256.Sum256(m.raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// Allows reports whether the manifest lists host and port, and which
// destination covers them. Anything it does not list is denied.
func (m *Manifest) Allows(host string, port int) (Destination, bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	}
	for _, d := range m.Destinations {
		if !matches(d.Host, host) {
			continue
		}
		for _, p := range d.Ports {
			if p == port {
				return d, true
			}
		}
	}
	return Destination{}, false
}

func matches(pattern, host string) bool {
	if addr, err := netip.ParseAddr(pattern); err == nil {
		return addr.String() == host
	}
	if suffix, ok := strings.CutPrefix(pattern, "*"); ok { // suffix keeps its leading dot
		if !strings.HasSuffix(host, suffix) {
			return false
		}
		sub := strings.TrimSuffix(host, suffix)
		return sub != "" && !strings.Contains(sub, ".") // exactly one more label
	}
	return pattern == host
}

// OutsideWithContent lists the destinations outside the office that can
// receive office content. A reader of a manifest usually wants these first.
func (m *Manifest) OutsideWithContent() []Destination {
	var out []Destination
	for _, d := range m.Destinations {
		if d.Where == Outside && d.Carries == Content {
			out = append(out, d)
		}
	}
	return out
}
