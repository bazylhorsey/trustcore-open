# Connectors

A connector is a program that lets an agent work with one other system: a
ticket tracker, a records database, a mail service. You can write it in any
language. The broker runs it once for each call, inside a sandbox, and trusts
it with as little as it can.

> **Status: new, and not yet in a release.** Connectors run on Linux 6.2 or
> newer with Landlock, on x86-64 and 64-bit Arm. It has been tested on x86-64
> with a 6.18 kernel. On any other system the service refuses to start with a
> connector configured, because without the sandbox a connector would have the
> broker's own rights.

## Try it

From the root of the repository, on Linux, with Go and Python 3.9 or newer:

```sh
sh examples/connector/try.sh
```

It starts a pretend ticket system and a pretend mail service, runs the
[Python connector](../examples/connector/tickets.py) against them, and shows
what happens when a connector tries to get out.

## Why

A tool written in Go, like the ones in [`hosttools`](../hosttools), is part of
the broker. It has to be reviewed as closely as the broker, because nothing
stops it from doing something other than what it says. That is fine for two
small tools. It does not work for a program that somebody else wrote to talk
to their product.

So a connector is not asked what it is about to do. An administrator writes
that down, and the sandbox holds the program to it:

| Declared as | Runs | Files it may change | Addresses it may be connected to |
| --- | --- | --- | --- |
| `read` | inside the grant | none | those marked `inside` |
| `write` | inside the grant | those listed under `write` | those marked `inside` |
| `send` | only after a person approves that exact call | those listed under `write` | all of those listed |

A verb that was declared as a read and tries to send something out does not
manage it. That includes a "read" from a system on the internet: asking an
outside system a question tells it something, so it has to be declared as
`send` and it waits for a person.

## Configure one

In the service's `config.json`:

```json
"connectors": [{
  "name": "tickets",
  "command": ["/opt/connectors/tickets.py", "tickets.office.example:8080"],
  "read": ["/etc/trustcore/tickets.password"],
  "connect": [
    {"address": "tickets.office.example:8080", "inside": true},
    {"address": "api.mailer.example:443"}
  ],
  "verbs": [
    {
      "name": "lookup", "effect": "read",
      "about": "Look up one ticket.",
      "path": "/{customer}/{ticket}",
      "args": [
        {"name": "customer", "about": "The customer's short name."},
        {"name": "ticket", "about": "The ticket number."}
      ]
    },
    {
      "name": "notify", "effect": "send",
      "about": "Email a customer about a ticket.",
      "path": "/{customer}/{ticket}",
      "args": [
        {"name": "customer", "about": "The customer's short name."},
        {"name": "ticket", "about": "The ticket number."},
        {"name": "to", "about": "The email address."},
        {"name": "body", "about": "What to say.", "payload": true}
      ]
    }
  ]
}]
```

| Setting | Meaning |
| --- | --- |
| `name` | What agents, grants and the log call it. |
| `command` | The program, as an absolute path, and its fixed arguments. It must belong to root or to the service's account and be writable by no one else. |
| `read` | Files and directories it may read, besides the system's own programs and libraries. Put its password here. The agent never sees it unless the connector returns it. |
| `write` | Directories it may also change, in verbs that write or send. |
| `connect` | Every address it may be connected to, as `host:port`. `inside` says the address is part of the office. |
| `seconds` | How long one call may take. Default 30, at most 600. |

For each verb:

| Setting | Meaning |
| --- | --- |
| `effect` | `read`, `write` or `send`, as in the table above. |
| `about` | What it does. The agent chooses by it and the person approving reads it. |
| `path` | What the call acts on, with arguments in braces. Grants are matched against it and the log records it, as `tickets:/acme/T-41`. |
| `ask` | Optional. Makes every call wait for a person, and says why. Use it for a write that cannot be undone. |
| `args` | The arguments, all text. `payload` marks one that carries content, such as a message body: it is kept out of the log, and content may fill it. For a `send`, every other argument counts as deciding where something goes. `optional` marks one that may be left out. |

**`inside` is your word for it.** The broker does not check where an address
is. If the machine has an [egress manifest](egress-manifest.md) configured,
the two have to agree: every address must be in the manifest, and one marked
`inside` must be listed there as `office`.

The service refuses to start if a connector's files would undo something else
in the configuration: if they touch the state directory, if a program or its
settings sit in a folder an agent may write to, or if it could change a
read-only folder or an outbound queue.

A person then opens it like a folder:

```sh
trustcore-broker grant --use tickets/acme:lookup,notify --why "Clear the Acme queue"
```

The agent sees one MCP tool for each verb, named `tickets_lookup` and
`tickets_notify`.

## Write one

The program does three things.

**Read one JSON object from standard input.**

```json
{"verb": "lookup", "args": {"customer": "acme", "ticket": "T-41"}}
```

**Write one to standard output**, up to 256 KiB, and exit. Either the text to
give back or what went wrong:

```json
{"text": "T-41: the badge reader at the side door is dead."}
{"error": "there is no such ticket"}
```

**Ask for each connection.** It cannot open one. The environment variable
`TRUSTCORE_CONNECT_FD` holds the number of a socket. Send it one message with
the address, written exactly as in `connect`. The answer is `ok` together with
a connected TCP socket, or a line saying why not. TLS is the program's own
business, as it would be on any other socket. In Python:

```python
def connect(address):
    with socket.socket(fileno=os.dup(int(os.environ["TRUSTCORE_CONNECT_FD"]))) as ask:
        ask.send(address.encode())
        answer, fds, _, _ = socket.recv_fds(ask, 1024, 1)
    if answer != b"ok":
        raise ConnectionError(answer.decode())
    return socket.socket(fileno=fds[0])
```

In Go, [`connector/client`](../connector/client) has `Serve` and `Dial`, which
do all three.

The working directory is new for every call and is deleted after it. Use it
for temporary files. A connector that has to remember something between calls
needs a directory listed under `write`.

## What the sandbox does

- **Files.** Landlock leaves the program the system's own programs and
  libraries, the certificates and time zone, its command, what `read` and
  `write` list, and its temporary directory. It cannot open the signing key,
  the log, a granted folder or another program's memory.
- **System calls.** A seccomp filter refuses what Landlock does not cover:
  making or accepting connections, reaching into other processes, changing the
  mode or owner of a file by name, namespaces and mounts, `io_uring`, and
  anything that leaves data in the kernel for a later call to find. Calls
  newer than the list was written against are answered as if they did not
  exist.
- **Privileges.** All capabilities are dropped and `no_new_privs` is set, so
  running as root, or running a set-uid program, gives nothing extra.
- **Processes.** Whatever the program starts stays in its process group, and
  the group is ended with the call. Nothing keeps running to pass something
  on later. On Linux 6.12 or newer it also cannot send signals to anything
  outside the sandbox.
- **What it says is content.** The text it returns gets the same label as the
  text of an email. Its error messages are shown to people and are not copied
  to the log, which keeps a digest.

Each connector's sandbox is set up once when the service starts, without
running the program, so a machine that cannot do it says so then.

## What it does not do

- **It does not check what a connector sends.** Once a person approves a
  `send`, the program runs with its outside addresses open. An honest one
  sends what was shown. A dishonest one can send anything it is able to read,
  to an address on its list. That is what is in its `read` and `write` lists,
  what this call was given, and what the `inside` systems tell it. Give each
  connector as little as it needs.
- **It does not check what a connector returns.** A dishonest one can lie
  about what a system said.
- **It does not limit memory or processor time**, beyond ending the call when
  its time is up. A service manager can: `MemoryMax=` and `CPUQuota=` in a
  systemd unit cover the service and its connectors together.
- **It leaves some things visible.** A sandboxed program can still learn
  whether a file exists, and the machine's name and kernel version.
- **On Linux before 6.12, it can signal the service's own processes.** That
  would let it stop the broker. It would not let it get anything out.
- **If the broker is killed outright in the middle of a call**, the connector
  is ended with it, but something the connector had started may not be. It
  stays in the sandbox. systemd ends it too, as part of the same unit.
- **A kernel bug can undo all of it.** The sandbox is as strong as the kernel
  that enforces it.
