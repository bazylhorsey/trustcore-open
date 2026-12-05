# The egress manifest

"Nothing leaves your network" can only be checked if the exceptions are
written down. A box needs a few: software updates, the clock, perhaps the
office's own mail server. The egress manifest is the list of every place a box
may connect to, what goes there, and why, in words an office manager can read.
Anything not on the list is refused.

**What this release contains** is the format, a checker, and a command that
prints a manifest in plain words. **What it does not contain** is the part
that enforces the list on the network. That is a gateway on the box, and it is
not in v0.1. A manifest on its own blocks nothing.

## An example

[`egress/testdata/office.json`](../egress/testdata/office.json), shortened to
two of its four destinations:

```json
{
  "type": "egress-manifest/v1",
  "issued": "2027-01-15",
  "mode": "allowlist",
  "destinations": [
    {
      "id": "updates",
      "host": "updates.vendor.example",
      "ports": [443],
      "protocol": "https",
      "where": "outside",
      "purpose": "Download signed software updates",
      "carries": "metadata",
      "details": "The box's id and current version number. No office content.",
      "starts": "box",
      "approval": "none"
    },
    {
      "id": "cloud-mail",
      "host": "*.mail.provider.example",
      "ports": [443],
      "protocol": "https",
      "where": "outside",
      "purpose": "Send an email a person approved, through the office's cloud mail account",
      "carries": "content",
      "details": "The exact message the person saw and approved, and nothing else.",
      "starts": "person",
      "approval": "each-time"
    }
  ]
}
```

## Reading one

```sh
trustcore-verify egress office.json
```

```
Egress manifest  issued 2027-01-15
Digest           sha256:9325aa43b9d3e097cce3dfaa76fbc384c2ea67cbca2a601cc51cdf1fd4c551d9
Mode             allowlist: only the places below are reachable; everything else is refused

4 destinations, 1 outside the office that can receive office content (each use needs a person's approval)

  updates  updates.vendor.example, https port 443, outside the office
      Why        Download signed software updates
      Carries    metadata: The box's id and current version number. No office content.
      Started by the box, on its own; no approval per use

  cloud-mail  *.mail.provider.example, https port 443, outside the office
      Why        Send an email a person approved, through the office's cloud mail account
      Carries    content: The exact message the person saw and approved, and nothing else.
      Started only by something a person asked for; a person approves each use
  ...

OK
```

The line to read first is the count of destinations outside the office that
can receive office content. For most offices it should be zero or one.

To ask about one destination:

```sh
trustcore-verify egress office.json --allows smtp.mail.provider.example:443
# smtp.mail.provider.example:443 is allowed, by "cloud-mail".

trustcore-verify egress office.json --allows collect.attacker.example:443
# collect.attacker.example:443 is not on the list, so it is refused.
```

The exit status is 0 for a valid manifest (and, with `--allows`, an allowed
destination), 1 otherwise. `--json` prints the result for other programs.

## Fields

| Field | Meaning |
| --- | --- |
| `type` | `egress-manifest/v1` |
| `issued` | The date this list was issued, `YYYY-MM-DD`. |
| `mode` | `allowlist`: only the listed destinations are reachable. `air-gapped`: nothing outside the office is reachable at all. |
| `destinations` | The list. |

Each destination:

| Field | Meaning |
| --- | --- |
| `id` | A short name, unique in the manifest. Lowercase letters, digits and hyphens. |
| `host` | A lowercase DNS name, `*.name` for exactly one level of subdomains, or an IP address. |
| `ports` | One or more ports. |
| `protocol` | A lowercase name such as `https`, `ntp` or `smb`. For people; it is not checked against the port. |
| `where` | `office`: on the office's own network. `outside`: anywhere else. |
| `purpose` | Why the box connects there, in plain words. Required. |
| `carries` | `nothing`: no information about the office or its work. `metadata`: technical facts such as a version number or a box id. `content`: office content, meaning documents, messages, or text derived from them. |
| `details` | Exactly what is sent, in plain words. Required. |
| `starts` | `box`: the box connects on its own schedule. `person`: only as part of something a person asked for. |
| `approval` | `none`, or `each-time`: a person approves every use. |

Unknown fields are an error. A misspelled `approval` must not turn into a
destination with no approval rule.

## The rules the format carries

A manifest that breaks one of these does not validate, whoever wrote it:

1. **Office content leaves the office only with a person's approval each
   time.** A destination with `where: outside` and `carries: content` must
   have `approval: each-time`.
2. **The box never sends office content outside on its own.** The same
   destination must have `starts: person`.
3. **Air-gapped means no outside destinations.** In `air-gapped` mode every
   destination must be `where: office`.
4. **An address is where it says it is.** A destination given as an IP address
   and marked `office` must be a private, loopback or link-local address. One
   marked `outside` must not be.
5. **Wildcards stay narrow.** `*.mail.provider.example` covers
   `smtp.mail.provider.example`. It does not cover `mail.provider.example`
   itself, or `a.b.mail.provider.example`. A wildcard for a whole top-level
   domain, a bare `*`, and an address range such as `10.0.0.0/8` are refused.

The first rule is the same one the broker applies to actions: anything that
leaves waits for a named person. The manifest states it for the network.

```
This manifest is not valid.
  the manifest is not valid: destination "cloud-mail": office content may leave the office only with a person's approval each time

FAILED
```

`where: office` on a host name is a statement by whoever wrote the manifest.
The format cannot check that a name resolves to an address inside the office.
A gateway must check the address it actually connects to.

## Matching

`Manifest.Allows(host, port)` answers whether a connection is on the list.

- Host names are compared without regard to case and without a trailing dot.
- A plain name matches only itself. `updates.vendor.example.evil.example` does
  not match `updates.vendor.example`.
- `*.name` matches exactly one more label.
- An IP address matches only the same address.
- The port must be one of the destination's ports.

Anything else is refused.

## The digest

`Manifest.Digest()` is the SHA-256 of the manifest file, byte for byte. A box
that passes it to the broker (`broker.Config.Release.Egress`) has it written
into the activity log when the broker starts and onto every
[receipt](receipts.md), which ties each receipt to the list that was in force.

Anyone holding the published manifest can compute the same digest and compare
it with a receipt. As with the rest of a receipt, this is what the box
reported: it says which list the box claimed to be using.

## For other tools

[`schemas/egress-manifest-v1.schema.json`](../schemas/egress-manifest-v1.schema.json)
is a JSON Schema for the format. It checks the shape of a manifest and rules 1
and 2. Host syntax, the private and public address rule, and the air-gapped
rule are checked only by the reference implementation in
[`egress`](../egress).

In Go:

```go
m, err := egress.Parse(data)            // validates; unknown fields are an error
d, ok := m.Allows("updates.vendor.example", 443)
for _, d := range m.OutsideWithContent() { /* the destinations to look at first */ }
```

## Publishing one

A manifest is useful to the degree that people outside the box can see it. A
vendor should publish the manifest for each release next to the release, and
an office should be able to read the one its box runs. An IT provider who
watches the office's network can then compare what the box does with what the
manifest says, without trusting the box.

## Stability

Fields will not change meaning within `egress-manifest/v1`. Because unknown
fields are an error, any addition will be a new version.
