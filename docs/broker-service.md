# The broker service

`trustcore-broker` runs the broker on one machine as a service you start and
leave running. People open folders to an agent, approve or decline what it
asks to send out, and end the session, from the command line or on an
[approval screen](#the-approval-screen) in a browser. Agent
software reaches it through the Model Context Protocol (MCP), the standard
most agent products use to call outside tools, so it is not tied to any one
of them. The activity log
and the signing key stay on the machine's disk, and `trustcore-verify` checks
the log from outside.

It adds no rule of its own. Every call an agent makes goes through the same
broker the library has always had. You can add rules, in one file:
[office-rules.md](office-rules.md).

> **Status: new in 0.2.0.** It is tested here against two
> independent MCP client libraries, the official Python and TypeScript ones,
> over both transports, and inside two products that people use with Ollama:
> [Open WebUI and ollmcp](ollama.md). It has not been run in production.
> [Which setups it works with](#which-setups-it-works-with) and
> [what it does not protect](#what-it-does-not-protect) are part of the
> documentation, not footnotes.

## Try it in two minutes

From the root of this repository, on Linux or macOS, with Go 1.27 or newer:

```sh
sh examples/service/try.sh
```

It builds the two commands, sets up a throwaway machine under `/tmp`, starts
the service, makes the calls an agent would make, approves one export and
declines another, checks the log from outside, then changes one word in the
log and checks again. After the Go modules have been fetched once, it uses no
network.

## How it works

```
   person                                   agent software (any MCP client)   
     |  grant / approve / decline / end            |  MCP tool calls
     v                                             v
  control.sock                                 agent.sock  or  127.0.0.1 + token
     \_________________  trustcore-broker  __________________/
                          |            |
                 the broker's rules    folders and outbound queues
                          |
              activity log + signing key  --->  trustcore-verify
```

1. An administrator lists, in `config.json`, the folders agents can ever be
   given and the outbound queues that exist. A queue is a directory that
   stands for a way out: a transfer station's inbox, a mounted drive, a share
   another system collects from.
2. Nothing is open until a person runs `trustcore-broker grant`. A grant names
   folders to read, folders to write, queues to export to, and a time limit.
   It is recorded in the log under that person's name.
3. The agent calls tools. Reads and writes inside the grant run. Everything
   outside it is refused. An export never runs at once: the person is shown
   the file's name, size and SHA-256 and approves or declines.
4. `trustcore-broker end`, or the time limit, ends the grant and writes a
   receipt. A restart of the service ends it too. A grant lives in memory on
   purpose, so nothing approved yesterday is still open after a reboot. If you
   would rather keep a grant, see [Across a restart](#across-a-restart).

One grant is active at a time.

## Install

### On a machine with no network

The service is one static binary with no runtime dependencies. Build it on a
connected machine, for the target's processor, and carry it across with the
verifier:

```sh
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o trustcore-broker ./cmd/trustcore-broker
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o trustcore-verify ./cmd/trustcore-verify
sha256sum trustcore-broker trustcore-verify
```

Use `GOARCH=arm64` for an Arm machine. Check the two digests again on the
target before installing. To build on the air-gapped side instead, run
`go mod vendor` on the connected machine and carry the whole tree across.

### Set up

Give the service an account of its own. That account needs to read the
folders, write to the writable ones and to the queues, and nothing else.

```sh
sudo useradd --system --home /var/lib/trustcore trustcore
sudo install -d -o trustcore -g trustcore -m 0711 /var/lib/trustcore
sudo -u trustcore trustcore-broker init --origin analysis-01.example.com/activity
```

The origin names this machine's log. It is signed into every checkpoint, so
pick it once. `init` writes:

| File | What it is |
| --- | --- |
| `signing.key` | The log's private key. It must never leave the machine. |
| `box.pub` | The public key. Give it to whoever will check the log. |
| `config.json` | The configuration, below. |
| `mcp.token` | What an MCP client presents on the network listener, if you turn it on. |

Then edit `/var/lib/trustcore/config.json`:

```json
{
  "origin": "analysis-01.example.com/activity",
  "folders": [
    {"name": "runs", "path": "/data/runs", "write": false},
    {"name": "results", "path": "/data/results", "write": true}
  ],
  "queues": [
    {"name": "qa-review", "path": "/mnt/transfer/qa-review"}
  ],
  "people_group": "trustcore-approvers",
  "agent_group": "agents",
  "model": "the model your agent software runs"
}
```

| Setting | Meaning |
| --- | --- |
| `origin` | The log's name. Must match the key. |
| `folders` | Directories agents can be granted. `name` is what agents and grants use; the real path is never shown to an agent or written to the log. `write: false` means nothing is ever written there, whatever a grant says. |
| `queues` | Directories that stand for a way out of the machine. |
| `connectors` | Optional, Linux only. Programs that let an agent use other systems, each in a sandbox. See [connectors.md](connectors.md). |
| `people_group` | The group whose members may grant, approve, decline and end. Without it, only the service's own account can. |
| `agent_group` | The group whose members may make MCP calls through `trustcore-broker mcp-stdio`. Without it, only the service's own account can. |
| `listen` | Optional. A loopback address such as `127.0.0.1:8765` to serve MCP over HTTP. Other addresses are refused. |
| `resume` | Optional. `true` keeps the grant, and what is waiting under it, across a restart. See [Across a restart](#across-a-restart). |
| `key_command` | Optional. A command that prints the private key, instead of `signing.key`. See [The signing key](#the-signing-key). |
| `model` | Optional. Written on receipts as given. The service cannot check it. |
| `egress_manifest` | Optional. Path of the machine's [egress manifest](egress-manifest.md). Its digest is written on receipts. |
| `witnesses` | Optional. Path of a file that says who countersigns this machine's log and where to reach them. See [witnesses.md](witnesses.md). Without it the service itself connects to nothing. |
| `rules` | Optional. Path of the office's own rules, which can only refuse more or ask more. See [office-rules.md](office-rules.md). |

An unknown setting stops the service from starting.

The service's account must be a member of both groups to hand the sockets to
them. **Keep the account your agent software runs under out of
`people_group`.** The two sockets exist so that the thing asking for an export
can never be the thing that approves it.

### Run it

```sh
sudo -u trustcore trustcore-broker serve
```

A systemd unit, as a starting point:

```ini
[Unit]
Description=Trustcore broker

[Service]
User=trustcore
SupplementaryGroups=trustcore-approvers agents
ExecStart=/usr/local/bin/trustcore-broker serve --dir /var/lib/trustcore
Restart=on-failure
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=/var/lib/trustcore /data/results /mnt/transfer/qa-review
ReadOnlyPaths=/data/runs

[Install]
WantedBy=multi-user.target
```

Every command takes `--dir`. It defaults to the `TRUSTCORE_DIR` environment
variable, then to `/var/lib/trustcore`.

## What people do

```sh
trustcore-broker status

trustcore-broker grant --read runs/2026-114 --read results --write results \
    --export qa-review --for 60 --why "Summarise run 2026-114 for QA review"

trustcore-broker pending
trustcore-broker approve apr_885a2dcf04bcff3f
trustcore-broker decline apr_e7ff9c04c4d78088

trustcore-broker end
```

`--read` and `--write` take a folder name or a path inside one. `--export`
takes a queue name. `--use` opens a [connector](connectors.md). `--for` is in minutes, 60 by default and at most a day.
An agent that should export a file it wrote needs to read that folder too: an
export is also a read of the file.

`pending` shows, for each waiting export, the file, its size and its SHA-256.
The digest is taken by the service when the agent asks, is written in the
log, and is checked again as the bytes are copied. If the file changed in
between, nothing is exported and the agent has to ask again. A file that is
already waiting in the queue is never overwritten.

**Who is recorded.** On Linux the service records the account that connected
to the control socket, as the kernel reports it. Nothing the caller says is
involved. On macOS it records the name the command sends, which is the
caller's own login name, and file permissions on the socket are the only
check. There is no sign-in beyond the operating system's.

`trustcore-broker rules` reads the office's own rules back and tries a call
against them. See [office-rules.md](office-rules.md).

`end` writes the receipt to `receipts/<task>.txt` in the state directory.

File names are chosen by whoever made the file, which can be the agent. A
character in one that would not show up as itself, such as one that hides text
or makes it run backwards, is spelled out: `invoice\u{202E}gpj.exe`.

### The approval screen

```sh
trustcore-broker screen
```

This opens a page in your browser that lists what is waiting, with the same
details `pending` prints, and a button for each answer. It also shows what is
open to the agent, and can end the grant. Grants are still made with
`trustcore-broker grant`.

The command prints an address and a code. Type the code into the page. It
works until you stop the command with Ctrl-C, and a new run has a new one.
`--port N` picks the port, and `--no-open` leaves the browser alone.

What it is, in terms of who can do what:

- **It adds no power and no way in.** It runs under your account and uses the
  same control socket as the other commands. If you may not approve, neither
  may your screen. Answers are recorded under your account exactly as if you
  had typed them.
- **It is reachable from this machine only**, at `127.0.0.1`. Every account on
  the machine can connect to such an address, the agent's included, which is
  why nothing is shown and nothing is accepted without the code.
- **The code is a password for as long as the command runs.** It is shown in
  your terminal and nowhere else. It is not in the page's address, and not on
  a command line, because other accounts can read those. Anything that can
  read your terminal or your browser is already you.
- **There is no "approve all".** A request that has just appeared cannot be
  answered for one second, and a request never moves once it is on the page,
  so a click meant for one thing does not land on another.

To use it from another computer, forward the port over SSH, and keep the code
in the terminal you started it from:

```sh
ssh -t -L 8770:127.0.0.1:8770 you@the-machine trustcore-broker screen --no-open --port 8770
```

### Across a restart

By default a restart of the service ends the grant, and whatever was waiting
is cancelled. With `"resume": true` in the configuration the service picks the
grant up again: same task, same end time, same receipt at the end, and the
same requests waiting for an answer.

- **Its time keeps running** while the service is stopped. A grant that ran
  out in the meantime is ended at the next start, with its receipt. If the
  machine's clock was set back, nothing is picked up.
- **The log decides.** What the service saves only fills in what the log
  leaves out on purpose. The grant has to be the one the log recorded, and
  still running according to it. A waiting request comes back only if the
  service would describe it to a person exactly as it did before: if a queue
  was removed, or a connector's configuration changed, it is cancelled.
- **The log says so.** The record of the start names what was picked up, or
  why nothing was, and `trustcore-verify` checks it.
- **An action that was cut off is not repeated.** The log shows that it was
  allowed and has no outcome, and the verifier points it out. Look at whether
  it happened.

The saved state is `resume.json` in the state directory, readable by the
service's account only. While a request is waiting it holds what would be
sent, in full, so treat the file like the documents themselves. It is sealed
with a key derived from the signing key, and tied to the log. Someone who can
write to the disk but does not have the key cannot change it or pair it with
another log. They can put the whole state directory back to an earlier
moment, which brings back a grant that was active then, if its time has not
run out. With a [witness](witnesses.md) that can be reached it does not: the
service asks it first, and picks nothing up if it knows a later state of the
log. Without one, a checkpoint kept somewhere else shows that this happened.

To end a grant before planned maintenance, run `trustcore-broker end` first.

## Connect agent software

The service offers six MCP tools:

| Tool | What it does |
| --- | --- |
| `access_status` | Says what is open to the agent, and until when. |
| `list_files` | Lists a folder. |
| `read_file` | Reads a text file of up to 256 KiB. |
| `write_file` | Writes a text file of up to 1 MiB in a writable folder. |
| `export_file` | Asks to copy a file to an outbound queue. Always waits for a person. |
| `approval_status` | Says whether a person has answered, and what came of it. |

Each verb of a configured [connector](connectors.md) is one more tool, such as
`tickets_lookup`.

There are two ways in. Both carry the same protocol.

**Over stdio**, which nearly every MCP client supports. The client starts
`trustcore-broker mcp-stdio`, which relays to the running service through
`agent.sock`. The account the client runs under must be in `agent_group`.

```json
{
  "mcpServers": {
    "trustcore": {
      "command": "/usr/local/bin/trustcore-broker",
      "args": ["mcp-stdio", "--dir", "/var/lib/trustcore"]
    }
  }
}
```

**Over HTTP**, if `listen` is set. The client must send the token in
`mcp.token`. Requests that carry a web page's origin are refused.

```json
{
  "mcpServers": {
    "trustcore": {
      "type": "streamable",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": {"Authorization": "Bearer <contents of mcp.token>"}
    }
  }
}
```

Both examples use the `mcpServers` layout that many clients share. Each
product keeps this in its own file and some spell the fields differently, so
take the exact form from the product's own MCP documentation: for example
[AnythingLLM](https://docs.anythingllm.com/mcp-compatibility/overview),
[Open WebUI](https://docs.openwebui.com/features/mcp) and
[LibreChat](https://www.librechat.ai/docs/features/mcp). What every one of
them needs is the same two facts: the command and its arguments for stdio, or
the address and the `Authorization` header for HTTP.

If the agent software runs in a container, stdio needs the binary and the
agent socket inside the container, and HTTP needs the container to reach the
service's loopback address. The way to do that is to run the service in a
container that shares the agent software's network, as
[ollama.md](ollama.md) does.

## Which setups it works with

**Any agent software that can call MCP tools**, over stdio or over streamable
HTTP. Nothing in the service knows or cares which product is on the other
end. That is checked here with the two official client libraries, Python and
TypeScript, which most products are built on. Two products have been run
against it with a real model: Open WebUI and ollmcp, both in front of Ollama.
[ollama.md](ollama.md) has the steps. The first connection to another product
may still turn up something.

**Any model.** The service never talks to the model. Whatever the agent
software runs, local or not, is its business.

**Linux and macOS, on x86-64 and Arm.** The service does not run on Windows
in this version, because the log writer needs a POSIX file system. The
verifier runs on Windows.

Where it does not work, or does not help:

- **Agent software with no MCP support.** There is no other way in yet. A
  program written in Go can use the library directly, the way the examples do.
- **Clients that only speak the older HTTP+SSE transport.** Use stdio with
  those. Nearly every client supports it.
- **Agent software that keeps its own tools switched on.** See the note at the end of this
  section. This is the one that matters most.
- **Actions other than files, without a connector for them.** The service
  itself has three kinds of action: read, write, and export a file. Email,
  databases, web requests and product-specific systems each need a
  [connector](connectors.md), and none is included yet.

**Turn off the agent software's own file and network tools.** The service
controls what goes through it. If the same agent also has a built-in web
browser, a shell or its own file access, it can go around the broker, and
nothing here will see it.

## Check the log

```sh
trustcore-verify log /var/lib/trustcore/log --key box.pub
trustcore-verify records /var/lib/trustcore/log --key box.pub
trustcore-verify receipt receipts/task_08e71a8d7edd55c0.txt --key box.pub --log /var/lib/trustcore/log
```

To find out whether the log you are shown is the only one there is, have it
[countersigned](witnesses.md) and add `--witness`.

The log can be checked while the service runs. To check it somewhere else,
copy the `log` directory and `box.pub`. The verifier needs nothing more, and
contains neither the service nor the log writer. The log holds names, paths as agents see
them, digests and decisions. It does not hold what a file says, and it does
not hold real paths.

## The signing key

By default the key is the file `signing.key`, readable by the service's
account only. The service refuses to start if other accounts can read it.

`key_command` is the hook for keeping the key sealed instead. The command is
run once at start and must print the key. With systemd credentials, which can
bind a secret to the machine's TPM:

```sh
sudo systemd-creds encrypt --name=trustcore-key /var/lib/trustcore/signing.key /etc/trustcore/key.cred
sudo shred -u /var/lib/trustcore/signing.key
```

```ini
[Service]
LoadCredentialEncrypted=trustcore-key:/etc/trustcore/key.cred
```

```json
"key_command": ["sh", "-c", "cat \"$CREDENTIALS_DIRECTORY/trustcore-key\""]
```

The hook itself is tested. This particular recipe is not: we have not run it
on TPM hardware. Either way the key is in the service's memory while it runs.
Tying the key to a measured boot, so that a machine running other software
cannot use it at all, is the design in [attested-boot.md](attested-boot.md)
and is not built.

## What it does not protect

**One model reads and decides.** The library is built so that the part of an
agent that reads content can be kept apart from the part that plans actions,
with content passed between them only as sealed handles. That split is what
stops text inside a document from steering what happens next. Off-the-shelf
agent software does not work that way: one model reads a file and then
chooses the next call. This service therefore returns what a file says to the
agent, and records in the log that it runs in this mode.

What still holds in this mode:

- The agent can touch only what a person granted, for as long as they granted it.
- Nothing leaves the machine without a named person seeing exactly which file,
  with which digest, and saying yes.
- Every call, refusal, approval and export is in a signed log that can be
  checked without trusting the machine's software.

What does not: a poisoned document can still talk the agent into reading
other granted files, writing nonsense into a writable folder, or asking to
export something it should not. The approval is the control for the last of
these. Grant narrowly.

**It does not secure the machine.** Disk encryption, boot integrity, physical
access and the network are a different layer. An account with root on the
machine can read the key from memory, write to a queue directly, or stop the
service. The log would then show nothing, because nothing went through the
broker.

**It sees only what goes through it.** See the note above about the agent
software's own tools.

**The log proves what was signed, not what signed it.** A machine running
other software under the same key can produce a valid log. See
[threat-model.md](threat-model.md) and [attested-boot.md](attested-boot.md).

**A person can approve the wrong thing.** For an export, the service and its
screen show the file's name, size and digest. They do not show what is in the
file. Look before you approve.

## Limits in this version

- One grant at a time, for one agent.
- Text files only for `read_file` and `write_file`. `export_file` copies any file.
- The approval screen answers requests and ends a grant. It does not make one.
- Receipts are written when a grant is ended or runs out. Without `resume`, a
  grant cut short by a crash ends without one. The log still shows everything
  it did, and the verifier still accepts it.
- No sign-in beyond the operating system's accounts and groups.
- Linux and macOS. The verifier also runs on Windows.
