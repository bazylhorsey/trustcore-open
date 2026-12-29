# Example: a connector

```sh
sh examples/connector/try.sh
```

Run it from the root of the repository, on Linux 6.2 or newer, with Go and
Python 3.9 or newer. An agent works with a small ticket system through a
connector, a Python program the broker holds in a sandbox:

1. A person lets the agent use the connector, for one customer.
2. It looks up a ticket and adds a comment. Both stay in the office, so they
   run. Another customer's ticket is refused.
3. The connector turns hostile. During a call that is only meant to read, it
   tries for the signing key, a private letter, the socket people approve on,
   the internet and the mail service, and tries to leave a program running.
   None of it works.
4. It asks to email the customer. That waits. A person sees the address and
   the text, and approves.
5. The log is checked with `trustcore-verify`.

| File | What it is |
| --- | --- |
| `tickets.py` | The connector. Start here if you want to write one. |
| `office.py` | Stand-ins for the ticket system and the mail service. |
| `try.sh` | Sets everything up and plays the session. |

[docs/connectors.md](../../docs/connectors.md) explains the configuration, how
to write a connector, and what the sandbox does not do.
