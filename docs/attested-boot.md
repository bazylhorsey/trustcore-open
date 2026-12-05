# Attested boot

> **Status: a design.** Nothing in this document runs on hardware yet. This
> release contains no TPM code and enforces none of what follows. The
> [`attest`](../attest) package fixes two data formats and one rule so the
> rest of the system can refer to them, and its hardware check is a stub that
> always refuses. Until the design has been validated on the target hardware,
> read every sentence here as "designed so that", not "is".

## The gap this closes

The activity log proves that its records are the ones the box signed. It does
not prove which software wrote them. A box running something other than this
code can keep a perfectly valid log of whatever it likes. The same is true of
the "software" and "model" lines on a receipt: today they are what the box
said about itself. [threat-model.md](threat-model.md) lists this first among
the known gaps.

Attested boot is the planned answer: tie the box's keys to proof of what it
booted.

## The idea

A box that has just been switched on can start, but it cannot use anything
that matters. The disk that holds the model, the office's documents and the
log-signing key is encrypted, and the box does not have the key.

As it boots, each stage measures the next into the machine's TPM, a small
chip that can only add to its record and never rewrite it. The box then
presents a signed statement of those measurements. Only if they match the
published values for a known release is the disk key released.

No match, no key. A box that booted something else stays locked out of its own
data and cannot sign the log as that box.

The design follows [A Phantom Zone for AI](https://bazylhorsey.github.io/writing/phantom-zone-for-ai/),
which describes it for GPU nodes in a rack. This document is the same design
cut down to one box in an office.

## How it is designed to work

1. **Firmware and Secure Boot.** The firmware measures itself, its settings
   and the Secure Boot state into the TPM's registers (PCRs). Secure Boot
   refuses boot code that is not signed by a trusted key.
2. **One signed image.** The kernel, the first-stage file system and the
   kernel's command line ship as a single signed file, so none of the three
   can be swapped on its own. The image is measured as it loads.
3. **The gate.** Before anything else starts, a small first stage puts the
   network into default-deny, applies the egress rules, sets up the isolation
   the model runtime will run in, and measures the live state of all of that
   into a register of its own. The gate fails closed: if any step does not
   complete, nothing that depends on it starts.
4. **Proof.** The TPM signs its register values together with a fresh random
   number chosen by whoever is checking (a quote). The checker replays the
   boot event log to explain the values, and compares them with the boot
   policy for the release.
5. **Key release.** On a match, the disk key is released and the box comes up.
   On a mismatch it is not, and the box says which registers differed.
6. **Receipts.** The digest of the measured state is written onto every
   receipt (`release.boot`), next to the software version. A receipt then
   names what the box was running in a way the hardware backs, and anyone can
   compare that digest with the published policy for the release.
7. **Afterwards.** Files are measured as they are run, and the checker can ask
   for a fresh quote at any time.

Boot order keeps honest software in line. Key release is what keeps everything
else out: a root user can run things in any order, and cannot make the TPM
report measurements that did not happen.

## What is in this release

The [`attest`](../attest) package holds the two formats and the rule.

**A boot policy** lists the register values a box must show to count as
running a given release. A vendor would publish one per release and hardware
model.

```json
{
  "type": "boot-policy/v1",
  "release": "0.1.0",
  "hardware": "example-128",
  "pcrs": {
    "0": "c3bf47ea1f4a4a605470313cacb3a44f4a461f68c6faeab07e737610cb5ac835",
    "7": "626f3d6aa0617d343f66a8b93b5bae97e56b80c89a7d5ac961b977e59b69203a",
    "11": "ba2d26e493a426dc83009f5ba4a8209fac99a9b04fe94884346de1885b5def7c"
  }
}
```

`pcrs` maps a TPM register number (0 to 23) to its expected SHA-256 value, in
hex. In this example register 0 would hold the firmware's measurement, 7 the
Secure Boot state and 11 the signed image. The values shown are made up.
Every register the policy lists must be present and equal. Registers the
policy does not list are ignored. Unknown fields are an error.

**A measurement digest** identifies one set of register values
(`Measurements.Digest`). It is what `release.boot` on a receipt is meant to
carry.

**The gate's rule** is `Gate.Release`: check the evidence, compare the
measurements with the policy, and only then fetch the key. If any step fails,
the function that holds the key is never called.

```go
gate := attest.Gate{Policy: policy, Verifier: attest.Hardware{}, Key: fetchDiskKey}
key, err := gate.Release(ctx, nonce, evidence)
// With attest.Hardware as the checker this always fails in v0.1:
// errors.Is(err, attest.ErrNotImplemented). No TPM evidence is checked yet.
```

The rule is tested with a stand-in checker. The part that reads a real TPM
quote, validates the chain of the attestation key and replays the event log
does not exist yet. The fields of `attest.Evidence` are placeholders for the
formats that hardware validation settles.

## What has to be validated first

No claim about attested boot should be made for any hardware until these have
answers on that hardware.

- **Is there a TPM the operating system can use?** Small AI systems differ.
  Some do not expose one.
- **Who holds the Secure Boot keys?** On some systems the platform key belongs
  to the manufacturer and the owner cannot enrol their own. Measured boot can
  still record what booted, and a policy can still pin it. But the set of
  code allowed to boot is then the manufacturer's to decide, and every image
  the manufacturer ever signed has to be considered.
- **Can the model runtime be fenced off?** The rack design passes whole GPUs
  to a virtual machine. On a system whose GPU is part of the main chip that
  may not be possible, and the isolation step needs a different mechanism.
- **Does the firmware measure consistently,** and is the event log available
  and complete?
- **Does the hardware tolerate the early memory-protection settings** the
  design calls for? Some does not.
- **Who checks the quote?** A rack has an attestation server. An office with
  no IT staff does not. The candidates are sealing the key to a signed policy
  inside the TPM itself, with no server at all, or a checker run by the
  office's IT provider. They fail differently, and the choice is open.
- **How does an update work?** Tying a key to exact register values breaks on
  every routine update. The key has to be tied to a signed policy that can be
  replaced, and old signed releases with known flaws have to stop being
  accepted.
- **What happens when the hardware dies?** A key that only this TPM will
  release is lost with it. Recovery needs a second way to the data that is
  not also a back door.

## What it would not cover, even when it works

- **What happens after boot.** Measurement shows what started. Someone who
  gets root on a running box can read what is in memory. Later measurements
  and fresh quotes limit how long that goes unnoticed. They do not undo it.
- **A disk that is already unlocked.** Refusing a key only works before the
  key was given. Revoking a running box means cutting its power.
- **What sits below the measurements.** The management controller and the
  earliest firmware are trusted. A compromise there is not seen.
- **Physical attacks on the box,** including on the wiring between the TPM
  and the processor.
- **A signed release that has a flaw.** Attestation shows which software is
  running. It does not show that the software is correct.
- **The reference values themselves.** Whoever can change the published
  policy or the signing keys can bless a different boot. Those need the same
  care as the hardware.

## Wording, until then

Everything else in this repository can be run and checked today. This cannot.
Until a named piece of hardware has been through the list above, the accurate
description is: the system is designed so that a box gets its keys only after
proving what it booted, and that design has not yet been validated on
hardware.
