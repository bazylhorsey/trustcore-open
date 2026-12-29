# Office rules

A grant says what an agent may do for one task. Office rules say what no agent
may do here, whatever it was granted, and what somebody has to look at first.
They are written down once, in one file, by whoever looks after the machine.

```cedar
@refuse("payroll is not for agents")
forbid (principal, action, resource in Resource::"files:/finance/payroll");

@ask("someone reads what goes on the website")
forbid (principal, action in Action::"write", resource in Resource::"files:/website");
```

With these in force, a grant on all of `finance` still leaves payroll closed,
and anything an agent writes into `website` waits for a person's yes.

**Rules can only take away.** The [built-in rules](threat-model.md#the-rules-and-what-makes-them-hold)
always apply, and a call needs a grant whatever this file says. There is no
way to write a rule that lets something through.

The language is [Cedar](https://www.cedarpolicy.com), an open policy language
with a [published reference](https://docs.cedarpolicy.com). Only a small part
of it is needed here, and this page describes that part. The rules are
evaluated by [cedar-go](https://github.com/cedar-policy/cedar-go).

## Set it up

1. Write the file, for example `/etc/trustcore/office.cedar`. Only its owner
   may be able to change it, and it must be outside every folder an agent or a
   connector may write to. The service refuses to start otherwise.
2. Name it in `config.json`: `"rules": "/etc/trustcore/office.cedar"`.
3. Read it back, and try some calls against it. Nothing is run, and the
   service does not have to be stopped or even running:

   ```sh
   sudo -u trustcore trustcore-broker rules
   sudo -u trustcore trustcore-broker rules files.read path=/finance/payroll/june.csv
   sudo -u trustcore trustcore-broker rules transfer.export file=/finance/q3.csv to=accountant \
       --who dana --at "2026-12-29 19:30"
   ```

   Add `--file new.cedar` to try a file before it takes the place of the
   other one.
4. Restart the service. A change takes effect only then. If a grant is kept
   [across the restart](broker-service.md#across-a-restart), it is under the
   new rules from then on, and so is what was already waiting for a person.

`trustcore-broker status` says how many rules are in force, and repeats
anything that looks wrong with them.

## Write a rule

Each rule has a line that says what it does and why, then the calls it is
about:

```cedar
@refuse("nothing leaves outside working hours")
forbid (principal, action in Action::"send", resource)
unless { context.hour >= 8 && context.hour < 18 };
```

- `@refuse("why")` refuses the call. `@ask("why")` makes it wait for a person,
  as an export does. Every rule has one or the other. The text is shown to
  the person or the agent and written to the log, so keep secrets out of it.
- `@id("name")` is optional, and gives the rule a name to be referred to by.
- `forbid` is always the word. Cedar's other word, `permit`, is refused when
  the file is read.
- When several rules apply to a call, one that refuses wins over one that asks.

### Who, what, and on what

| Part | Write | It means |
| --- | --- | --- |
| `principal` | `principal == Person::"dana"` | The person whose grant the call is made under, by the name the log has. |
| `action` | `action == Action::"files.write"` | One verb of one tool. `trustcore-broker rules` lists the ones on this machine. |
| | `action in Action::"send"` | Everything with that effect: `read`, `write` (changes something inside) or `send` (reaches outside). |
| `resource` | `resource in Resource::"files:/finance"` | That folder and everything in it, exactly as a grant on it would cover. |
| | `resource == Resource::"files:/finance/q3.csv"` | That name only. For a folder this leaves out what is in it, which is rarely what you want. |

Left bare, as in `(principal, action, resource)`, each part means any.

### Conditions

After `when` the rule applies if the condition holds, and after `unless` if it
does not. Conditions can ask about:

| Name | What it is |
| --- | --- |
| `context.tool`, `context.verb` | The two halves of the action, for example `"files"` and `"write"`. |
| `context.resource` | The resource as text, for `like`: `context.resource like "files:/finance/*.xlsx"`. |
| `context.args` | The call's arguments: `path` and `text` for a write, `file` and `to` for an export, and for a [connector](connectors.md) whatever its verbs declare. |
| `context.hour`, `context.weekday` | 0 to 23, and `"monday"` to `"sunday"`, by the machine's clock and time zone. In a container that is UTC unless you set `TZ`. |
| `context.now` | The moment itself, as a Cedar `datetime`. |
| `context.from_content` | The names of the arguments that were filled in from something an agent read. This works only for software built around the [planner and reader split](architecture.md#labels-and-handles). Through the service one model does both, nothing can tell the two apart, and it is always empty. |

A whole number in an argument is a number. One with a fraction is a Cedar
`decimal` if it has at most four places, and has to be compared as one.
Arguments of connectors are always text.

### Some to start from

```cedar
// Contracts are changed by people.
@refuse("contracts are changed by people")
forbid (principal, action in [Action::"write", Action::"send"], resource in Resource::"files:/contracts");

// Only two people may have agents work with client files.
@refuse("ask dana or lee to open client files to an agent")
forbid (principal, action, resource in Resource::"files:/clients")
unless { principal in [Person::"dana", Person::"lee"] };

// At weekends nobody is there to approve, so nothing leaves.
@refuse("nothing leaves at weekends")
forbid (principal, action in Action::"send", resource)
when { ["saturday", "sunday"].contains(context.weekday) };

// Anything that deletes, in whatever system, is looked at first.
@ask("a person looks before anything is deleted")
forbid (principal, action, resource)
when { context.verb like "delete*" };
```

## A call is judged on everything it touches

Exporting a file is a call on the outbound queue. It is also a read of that
file, and it sends that file out. So each of these stops an export of a
contract: a rule about `transfer.export`, one about `files.read` on
`files:/contracts`, and one about `send` on `files:/contracts`.

The same holds for a file that has two names because a link leads to it. A
call through the link is a call on what it leads to, both need the grant, and
a rule about either applies.

## Mistakes

A list of things to refuse fails silently: a rule with a misspelled name
matches nothing, and nothing seems to be wrong. So:

- **What could never match anywhere stops the service from starting.** That
  includes a type other than `Person`, `Action` and `Resource`, a
  `context.` name that does not exist, `"Saturday"` with a capital, and
  `action == Action::"read"`, which needs `in`.
- **What matches nothing on this machine is pointed out**, by `rules`, at the
  start and in `status`: an action no tool has, a folder that is not
  configured, a file that is not there now. It is not an error, because one
  file may serve several machines.
- **A rule that cannot be worked out for a call refuses it.** If a condition
  compares an amount and the call has none, the call is refused, and the log
  says which rule it was. Write `context.args has amount && ...` if a call
  without one should pass.

None of this can tell whether a rule means what you wanted. Trying the calls
you have in mind can.

## In the log and on receipts

The record the service writes when it starts holds the SHA-256 of the rules
file, and so does every receipt, under `release.policy`. Keep each version of
the file you use. Then anyone can tell which one was in force, with
`sha256sum office.cedar`. If the file changed while a grant was kept across a
restart, its receipt names the later one, and the log has both.

A refusal or a request for approval that a rule caused says so in its reason:
`office rule: payroll is not for agents`.

`trustcore-verify` does not evaluate these rules. It checks the built-in ones,
which it has. It cannot tell from the log that an office rule should have
stopped something and did not.

## What rules do not do

- **They go by where something is, not by what it says.** An agent that may
  read a file can write what it read somewhere else. If a file must not
  leave, refuse reading it. Refusing only to send it stops the file and not
  its contents.
- **They know a file by its path.** Links are followed, and on a disk that
  does not care about upper and lower case neither does the check. A second
  hard link to a file, or a second mount of a directory, is a different path.
- **They know another system by what its connector is told.** If a system
  answers to both `42` and `042`, a rule about one is not about the other.
- **They hold for agents.** A person who acts through a program that embeds
  the broker, outside any task, is not judged by them.
- **They do not say who may approve.** Anyone who can approve can approve what
  a rule asks about. The log has their name.
- **They depend on the machine's clock** where they ask about time.

## In a program of your own

[`officerules`](../officerules) is a package. `officerules.Parse` returns
something to put in `broker.Config.Extra`. Put its `Digest` in
`Release.Policy`, so that the log and receipts carry it. Any other
`policy.Evaluator` works in its place: the broker does not know about Cedar.
