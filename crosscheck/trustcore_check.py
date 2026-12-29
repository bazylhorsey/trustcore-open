#!/usr/bin/env python3
# Copyright 2026 The Trustcore Authors
# SPDX-License-Identifier: Apache-2.0
"""Check a Trustcore Open activity log or receipt.

This program uses none of the code in the rest of the repository and nothing
beyond Python 3.9 itself. It was written from docs/verification.md, and the
section numbers in it are the ones of that document. It exists to find
mistakes in trustcore-verify, and in the document. See README.md next to it.

It reads a log into memory, and it is slow. For everyday use there is
trustcore-verify.
"""

import argparse
import base64
import datetime
import hashlib
import json
import os
import re
import sys


class Bad(Exception):
    """Something that cannot be trusted, or cannot be read."""


# ---- 1. Building blocks

def sha256(data):
    return hashlib.sha256(data).digest()


def leaf_hash(record):
    return sha256(b"\x00" + record)


def node_hash(left, right):
    return sha256(b"\x01" + left + right)


def tree_root(leaves):
    """The root of the tree over a list of leaf hashes."""
    if not leaves:
        return sha256(b"")
    # Joining neighbours, and carrying one that has none up as it is, gives
    # the same tree as splitting at the largest power of two.
    level = list(leaves)
    while len(level) > 1:
        odd = level[-1:] if len(level) % 2 else []
        level = [node_hash(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)] + odd
    return level[0]


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


BASE64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")


def unbase64(text):
    if not BASE64.fullmatch(text):
        raise Bad("that is not base64")
    return base64.b64decode(text)


def decimal(text):
    """A number in decimal digits, without a leading zero, below 2^63."""
    if not re.fullmatch(r"0|[1-9][0-9]{0,18}", text) or int(text) >= 1 << 63:
        raise Bad("%r is not a number as it should be written" % text)
    return int(text)


# Ed25519, as in RFC 8032.

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
ROOT_OF_MINUS_ONE = pow(2, (P - 1) // 4, P)


def point_add(p, q):
    a = (p[1] - p[0]) * (q[1] - q[0]) % P
    b = (p[1] + p[0]) * (q[1] + q[0]) % P
    c = 2 * p[3] * q[3] * D % P
    d = 2 * p[2] * q[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def point_times(n, p):
    out = (0, 1, 1, 0)
    while n:
        if n & 1:
            out = point_add(out, p)
        p = point_add(p, p)
        n >>= 1
    return out


def point_encode(p):
    z = pow(p[2], P - 2, P)
    x, y = p[0] * z % P, p[1] * z % P
    return (y | (x & 1) << 255).to_bytes(32, "little")


def point_decode(data):
    n = int.from_bytes(data, "little")
    sign, y = n >> 255, n & ((1 << 255) - 1)
    if y >= P:
        return None
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if (x * x - xx) % P:
        x = x * ROOT_OF_MINUS_ONE % P
    if (x * x - xx) % P or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = point_decode((4 * pow(5, P - 2, P) % P).to_bytes(32, "little"))


def ed25519_ok(key, message, signature):
    if len(key) != 32 or len(signature) != 64:
        return False
    a = point_decode(key)
    s = int.from_bytes(signature[32:], "little")
    if a is None or s >= L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), "little") % L
    minus_a = (P - a[0], a[1], 1, P - a[3])
    return point_encode(point_add(point_times(s, BASE), point_times(k, minus_a))) == signature[:32]


# Keys.

LOG_KEY, WITNESS_KEY = 1, 4
SPACE = re.compile("[\t-\r \x85\xa0\u1680\u2000-\u200a\u2028\u2029\u202f\u205f\u3000]")


def name_ok(name):
    return name != "" and "+" not in name and not SPACE.search(name)


class Key:
    def __init__(self, line, algorithm):
        parts = line.split("+", 2)
        if len(parts) != 3 or not name_ok(parts[0]) or not re.fullmatch("[0-9a-fA-F]{8}", parts[1]):
            raise Bad("that is not a key")
        self.name, self.id = parts[0], bytes.fromhex(parts[1])
        self.data = unbase64(parts[2])
        if self.data[:1] != bytes([algorithm]) or len(self.data) != 33:
            raise Bad("this program does not know that kind of key")
        if sha256(self.name.encode() + b"\n" + self.data)[:4] != self.id:
            raise Bad("the id in that key does not belong to it")
        self.algorithm, self.key = algorithm, self.data[1:]

    def signed(self, text, signature):
        if self.algorithm == LOG_KEY:
            return ed25519_ok(self.key, text, signature)
        when = int.from_bytes(signature[:8], "big")  # section 3
        if len(signature) != 72 or when >= 1 << 63:
            return False
        return ed25519_ok(self.key, b"cosignature/v1\ntime %d\n" % when + text, signature[8:])


# ---- 2. The checkpoint

def open_note(note, keys):
    """The text of a signed note, and which of the keys signed it."""
    try:
        whole = note.decode("utf-8")
    except UnicodeDecodeError:
        raise Bad("the checkpoint is not text")
    if any(c < " " and c != "\n" for c in whole):
        raise Bad("the checkpoint has control characters in it")
    text, gap, rest = whole.rpartition("\n\n")
    if not gap or not rest.endswith("\n"):
        raise Bad("the checkpoint is not a signed note")
    text += "\n"
    lines = rest[:-1].split("\n")
    if len(lines) > 100:
        raise Bad("the checkpoint has too many signatures")
    signatures = []
    for line in lines:
        m = re.fullmatch("— ([^ ]*) ([^ ]*)", line)
        if not m or not name_ok(m[1]):
            raise Bad("the checkpoint is not a signed note")
        data = unbase64(m[2])
        if len(data) < 5:
            raise Bad("the checkpoint is not a signed note")
        signatures.append((m[1], data[:4], data[4:]))

    signers = []
    for name, key_id, signature in signatures:
        for key in keys:
            if (key.name, key.id) == (name, key_id) and key not in signers:
                if not key.signed(text.encode(), signature):
                    raise Bad("the signature by %s is not good" % name)
                signers.append(key)
    return text, signers


class Checkpoint:
    def __init__(self, note, key):
        text, signers = open_note(note, [key])
        if not signers:
            raise Bad("the checkpoint is not signed with the key you gave")
        if len(text.encode()) > 1000000:
            raise Bad("the checkpoint is too long")
        lines = text[:-1].split("\n")
        if len(lines) < 3 or "" in lines[3:]:
            raise Bad("the checkpoint does not have the lines it should")
        self.name, self.size, self.root = lines[0], decimal(lines[1]), unbase64(lines[2])
        if len(self.root) != 32:
            raise Bad("the root in the checkpoint is not a hash")
        if self.name != key.name:
            raise Bad("the checkpoint is for another log")
        if self.size == 0 and self.root != sha256(b""):
            raise Bad("the root of a log with no records is not the one in the checkpoint")


# ---- 3. Countersignatures

class Witnesses:
    """One witness's key, or a policy."""

    def __init__(self, text):
        self.keys, self.groups, self.quorum = {}, {}, None
        text = text.strip()
        if not re.search(r"\s", text):
            self.keys["it"], self.quorum = Key(text, WITNESS_KEY), "it"
            return
        members = []
        for line in text.split("\n"):
            words = line.split("#", 1)[0].split()
            if not words:
                continue
            if words[0] in ("witness", "group") and len(words) > 1 and (words[1] in self.keys or words[1] in self.groups):
                raise Bad("the policy defines %s twice" % words[1])
            if words[0] == "witness" and len(words) >= 3:
                key = Key(words[2], WITNESS_KEY)
                if any(key.data == other.data for other in self.keys.values()):
                    raise Bad("the policy has one key twice")
                self.keys[words[1]] = key
            elif words[0] == "group" and len(words) >= 4:
                names = words[3:]
                for name in names:
                    if name not in self.keys and name not in self.groups:
                        raise Bad("the policy does not say who %s is" % name)
                    if name in members:
                        raise Bad("the policy counts %s twice" % name)
                    members.append(name)
                need = {"any": 1, "all": len(names)}.get(words[2]) or decimal(words[2])
                if not 1 <= need <= len(names):
                    raise Bad("a group in the policy needs an impossible number of members")
                self.groups[words[1]] = (need, names)
            elif words[0] == "quorum" and len(words) >= 2 and self.quorum is None:
                self.quorum = words[1]
            else:
                raise Bad("the policy has a line that is not understood")
        if self.quorum not in self.keys and self.quorum not in self.groups:
            raise Bad("the policy has no quorum")

    def check(self, note):
        _, signers = open_note(note, list(self.keys.values()))

        def met(name):
            if name in self.keys:
                return self.keys[name] in signers
            need, names = self.groups[name]
            return sum(met(n) for n in names) >= need

        if not met(self.quorum):
            raise Bad("the checkpoint is not countersigned as you asked")


# ---- 4. The records

def tile_name(number):
    out = "%03d" % (number % 1000)
    while number >= 1000:
        number //= 1000
        out = "x%03d/%s" % (number % 1000, out)
    return out


def tiles(entries):
    """The number and width of every tile that holds this many entries."""
    for first in range(0, entries, 256):
        yield first // 256, min(256, entries - first)


class Directory:
    def __init__(self, path):
        self.path = path

    def read(self, name):
        try:
            with open(os.path.join(self.path, *name.split("/")), "rb") as f:
                return f.read()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as e:
            raise Bad("cannot read %s: %s" % (name, e.strerror))

    def tile(self, kind, number, width):
        """A tile's bytes, and whether more than its own entries may follow."""
        name = "tile/%s/%s" % (kind, tile_name(number))
        if width < 256:
            data = self.read("%s.p/%d" % (name, width))
            if data is not None:
                return data, False
        data = self.read(name)
        if data is None:
            raise Bad("%s is missing" % name)
        return data, width < 256


def read_records(directory, checkpoint):
    records = []
    for number, width in tiles(checkpoint.size):
        data, more = directory.tile("entries", number, width)
        at = 0
        for _ in range(width):
            end = at + 2 + int.from_bytes(data[at:at + 2], "big")
            if len(data) < at + 2 or len(data) < end:
                raise Bad("bundle %d ends too early" % number)
            records.append(data[at + 2:end])
            at = end
        if at != len(data) and not more:
            raise Bad("bundle %d has more in it than its records" % number)

    leaves = [leaf_hash(r) for r in records]
    if tree_root(leaves) != checkpoint.root:
        raise Bad("the records are not the ones the checkpoint was signed for")

    level, hashes = 0, leaves
    while hashes:
        for number, width in tiles(len(hashes)):
            data, more = directory.tile(level, number, width)
            want = b"".join(hashes[number * 256:number * 256 + width])
            if data[:len(want)] != want or (len(data) != len(want) and not more):
                raise Bad("hash tile %d on level %d is not what the records give" % (number, level))
        hashes = [tree_root(hashes[i:i + 256]) for i in range(0, len(hashes) - 255, 256)]
        level += 1
    return records, leaves


class Log:
    def __init__(self, path, key):
        self.directory = Directory(path)
        self.note = self.directory.read("checkpoint")
        if self.note is None:
            raise Bad("there is no checkpoint")
        self.key = key
        self.checkpoint = Checkpoint(self.note, key)
        self.records, self.leaves = read_records(self.directory, self.checkpoint)

    # ---- 5. That the log has only grown

    def continues(self, older_note):
        older = Checkpoint(older_note, self.key)
        if older.size > self.checkpoint.size:
            raise Bad("records were taken off the end since the older checkpoint")
        if tree_root(self.leaves[:older.size]) != older.root:
            raise Bad("records were changed since the older checkpoint")


# ---- 6. Reading a record

class Number(str):
    """A number, as the text it was written with."""


def read_json(data):
    """The value in some JSON, or Bad if two readers could differ about it."""

    def members(pairs):
        out = dict(pairs)
        if len(out) != len(pairs):
            raise Bad("an object has two members with one name")
        return out

    def no_constant(name):
        raise Bad("%s is not JSON" % name)

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise Bad("it is not text")
    deep = 0
    for c in re.sub(r'"(?:[^"\\]|\\.)*"', "", text, flags=re.S):
        deep += (c in "[{") - (c in "]}")
        if deep > 1000:
            raise Bad("it is nested too deep")
    try:
        value = json.loads(text, object_pairs_hook=members, parse_int=Number, parse_float=Number, parse_constant=no_constant)
        # Half of a surrogate pair cannot be written as UTF-8.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    except (ValueError, RecursionError):
        raise Bad("it is not JSON")
    return value


# A kind is a function that takes a value and returns it as that kind.

def text(v):
    if v is None:
        return ""
    if type(v) is not str:
        raise Bad("there is something else where a text should be")
    return v


def yes_or_no(v):
    if v is not None and type(v) is not bool:
        raise Bad("there is something else where yes or no should be")
    return bool(v)


def whole(low, high, pattern):
    def read(v):
        if v is None:
            return 0
        if type(v) is not Number or not re.fullmatch(pattern, v) or not low <= int(v) <= high:
            raise Bad("there is something else where a whole number should be")
        return int(v)
    return read


index = whole(0, (1 << 64) - 1, "[0-9]{1,20}")
integer = whole(-(1 << 63), (1 << 63) - 1, "-?[0-9]{1,19}")


def anything(v):
    return v


def list_of(kind):
    def read(v):
        if v is not None and type(v) is not list:
            raise Bad("there is something else where a list should be")
        return [kind(x) for x in v or []]
    return read


def set_of(kind):
    def read(v):
        if v is not None and type(v) is not dict:
            raise Bad("there is something else where an object should be")
        return {name: kind(x) for name, x in (v or {}).items()}
    return read


def object_with(strict=False, **kinds):
    def read(v):
        v = set_of(anything)(v)
        if strict and not set(v) <= set(kinds):
            raise Bad("an object has a member it should not have")
        return {name: kind(v.get(name)) for name, kind in kinds.items()}
    return read


def or_none(kind):
    return lambda v: None if v is None else kind(v)


ACTIVITY, RECEIPT = "activity-entry/v1", "ai-receipt/v1"

activity_record = object_with(
    type=text, time=text, decision=text, actor=text, who=text, task=text, tool=text, verb=text, resource=text,
    effect=text, reason=text,
    also=list_of(object_with(resource=text, verb=text)),
    args=set_of(anything),
    labels=set_of(object_with(trust=text, source=text, kind=text, sensitivity=text)),
    payload=list_of(text), ref=or_none(index), detail=set_of(anything))

receipt_statement = object_with(
    type=text, time=text, log=text, task=text, who=text, request=text, ended=text,
    release=object_with(version=text, policy=text, egress=text, boot=text, model=object_with(name=text, digest=text)),
    sources=list_of(object_with(ref=text, digest=text)), outputs=list_of(object_with(ref=text, digest=text)),
    approvals=list_of(object_with(by=text, time=text, action=text, entry=index)),
    entries=object_with(first=index, last=index, count=integer, digest=text))

# Parts of a record's detail. These may have no members but the ones named.
direct_list = set_of(list_of(object_with(True, tool=text, verb=text)))
resumed_list = list_of(object_with(True, task=text, waiting=list_of(integer)))
scope_list = list_of(object_with(True, resource=text, verbs=list_of(text), approval=yes_or_no, constraints=set_of(list_of(text))))


def moment(v):
    """A time in microseconds, or None if it is not written as it should be."""
    if type(v) is not str or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z", v):
        return None
    try:
        t = datetime.datetime(int(v[:4]), int(v[5:7]), int(v[8:10]), int(v[11:13]), int(v[14:16]), int(v[17:19]), int(v[20:26]))
    except ValueError:
        return None
    return (t - datetime.datetime.min) // datetime.timedelta(microseconds=1)


def is_commitment(v):
    return (type(v) is dict and set(v) == {"$digest", "$bytes"} and type(v["$bytes"]) is Number
            and type(v["$digest"]) is str and re.fullmatch("sha256:[0-9a-f]{64}", v["$digest"]) is not None)


NOTHING = [digest(b""), digest(b"null"), digest(b"[]"), digest(b"{}")]


# ---- 7. The rules

GRANT = "an action runs only inside a grant"
ANSWERS = "every outcome answers an earlier record"
APPROVAL = "a named person approves every send"
SHOWN = "what ran is what was shown"
LIFETIME = "nothing happens outside a task's lifetime"
ROUTING = "content never chooses a destination"
CONTENT = "the log does not copy content"
MATCHES = "a receipt matches its task's records"
NAME = "decisions by people carry a name"
RESTART = "a restart ends all access"
READABLE = "readable record"
CLOCK = "time moves forward"
UNKNOWN = "unknown record type"
UNFINISHED = "unfinished business"

DESTINATIONS = ("to", "cc", "bcc", "recipient", "recipients", "attendees", "share_with", "url", "host", "endpoint",
                "webhook", "destination")
A_MINUTE = 60 * 1000000


class Task:
    def __init__(self, who, start):
        self.who, self.start = who, start
        self.ended = None      # the record at which its access ended
        self.grant = None      # its scopes, if they can be read
        self.expires = None    # when they run out, if that can be read
        self.records = []      # index and leaf hash of each
        self.approvals = {}    # by index: who, action, time
        self.receipt = False


class Open:
    def __init__(self, entry, answers=None):
        self.entry = entry
        self.answered = False
        self.answers = answers  # for an approval: the request it answers


def covers(a, b):
    kind_a, _, path_a = a.partition(":")
    kind_b, _, path_b = b.partition(":")
    path_a = path_a.rstrip("/")
    return a == b or (kind_a == kind_b and (path_a == "" or path_b.startswith(path_a + "/")))


def same(a, b):
    """Whether two values are the same. A number is never the same as a text."""
    if type(a) is not type(b):
        return False
    if type(a) is dict:
        return set(a) == set(b) and all(same(a[k], b[k]) for k in a)
    if type(a) is list:
        return len(a) == len(b) and all(map(same, a, b))
    return a == b


def say_the_same(a, b):
    return all(same(a[k], b[k]) for k in ("args", "labels", "also", "payload", "effect"))


def as_texts(v):
    """The texts a constraint is compared with, or None if there are none."""
    out = []
    for x in v if type(v) is list else [v]:
        if type(x) is bool:
            x = "true" if x else "false"
        if type(x) not in (str, Number):
            return None
        out.append(str(x))
    return out or None


HOLDS, UNCLEAR, FAILS = "holds", "unclear", "fails"


def constraint(args, name, allowed):
    if args is None:
        return UNCLEAR
    v = args.get(name)
    if is_commitment(v):
        return HOLDS if v["$digest"] in [digest(a.encode()) for a in allowed] else UNCLEAR
    texts = as_texts(v)
    return HOLDS if texts and all(t in allowed for t in texts) else FAILS


class Replay:
    def __init__(self, log_name, records):
        self.log_name = log_name
        self.problems, self.warnings = [], []
        self.starts = 0
        self.outside = {"person": set(), "system": set()}
        self.tasks = {}
        self.open = {}
        self.latest = None
        self.counts = dict.fromkeys(("tasks_started", "tasks_ended", "tasks_resumed", "receipts", "sent_outside",
                                     "approvals", "refused", "unknown_records"), 0)
        for self.i, record in enumerate(records):
            self.leaf = leaf_hash(record)
            self.record(record)
        self.finish()
        self.problems.sort()
        self.warnings.sort()

    def problem(self, rule, what):
        self.problems.append((self.i, rule, what))

    def warning(self, rule, what, i=None):
        self.warnings.append((self.i if i is None else i, rule, what))

    # Before anything else

    def record(self, data):
        try:
            value = read_json(data)
            if type(value) is not dict:
                raise Bad("it is not an object")
        except Bad as e:
            self.counts["unknown_records"] += 1
            return self.problem(READABLE, str(e))
        if value.get("type") == RECEIPT:
            self.counts["receipts"] += 1
            return self.receipt(value)
        if value.get("type") != ACTIVITY:
            self.counts["unknown_records"] += 1
            return self.warning(UNKNOWN, "its type is not known")
        try:
            e = activity_record(value)
        except Bad as why:
            return self.problem(READABLE, str(why))
        self.activity(e)

    # For every activity record

    def activity(self, e):
        e["moment"] = moment(e["time"])
        if e["moment"] is None:
            self.problem(READABLE, "its time is not written as times are")
        else:
            if self.latest is not None and e["moment"] < self.latest:
                self.warning(CLOCK, "it is earlier than the one before it")
            self.latest = e["moment"]

        for name, v in e["args"].items():
            label = e["labels"].get(name)
            carries = name in e["payload"] or (label is not None and (
                label["sensitivity"] == "private" or (label["trust"] != "trusted" and label["kind"] != "sender")))
            if carries and not is_commitment(v):
                self.problem(CONTENT, "%s carries content and is there as it is" % name)

        task = self.tasks.get(e["task"]) if e["task"] else None
        if task:
            task.records.append((self.i, self.leaf))

        step = {
            "started": self.started, "plan_approved": self.plan_approved, "needs_approval": self.needs_approval,
            "approved": self.decided, "declined": self.decided, "allowed": self.allowed, "executed": self.outcome,
            "failed": self.outcome, "access_ended": self.access_ended, "delegated": self.live, "note": self.live,
            "denied": self.denied,
        }.get(e["decision"])
        if step:
            step(e, task)
        else:
            self.warning(UNKNOWN, "its decision is not known")

    def live(self, e, task):
        if not e["task"]:
            return True
        if task is None:
            self.problem(LIFETIME, "its task never started")
        elif task.ended is not None:
            self.problem(LIFETIME, "its task's access has ended")
        elif task.start != self.starts:
            self.problem(RESTART, "its task began before a restart")
        else:
            return True
        return False

    def answers(self, e, decision):
        """The open record that this one answers, or None."""
        earlier = self.open.get(e["ref"])
        if e["ref"] is None:
            self.problem(ANSWERS, "it does not say what it answers")
        elif earlier is None or earlier.entry["decision"] != decision:
            self.problem(ANSWERS, "record %d is not an open %s record" % (e["ref"], decision))
        elif earlier.answered:
            self.problem(ANSWERS, "record %d was answered before" % e["ref"])
        elif any(earlier.entry[k] != e[k] for k in ("task", "tool", "verb", "resource")):
            self.problem(ANSWERS, "record %d is about something else" % e["ref"])
        else:
            earlier.answered = True
            return earlier
        return None

    def started(self, e, _):
        self.starts += 1
        self.outside = {"person": set(), "system": set()}
        try:
            for actor, acts in direct_list(e["detail"].get("direct")).items():
                if actor in self.outside:
                    self.outside[actor] = {(a["tool"], a["verb"]) for a in acts}
        except Bad:
            pass

        try:
            resumed = resumed_list(e["detail"].get("resumed"))
        except Bad:
            self.problem(READABLE, "it does not say which tasks it picks up")
            resumed = []
        waiting = set()
        for r in resumed:
            task = self.tasks.get(r["task"])
            if task is None or task.ended is not None or task.start != self.starts - 1:
                self.problem(RESTART, "it picks up task %s, which was not running" % r["task"])
                continue
            task.start = self.starts
            self.counts["tasks_resumed"] += 1
            for i in r["waiting"]:
                request = self.open.get(i)
                if (request is None or request.answered or request.entry["decision"] != "needs_approval"
                        or request.entry["task"] != r["task"]):
                    self.problem(RESTART, "it says record %d is waiting, and it was not" % i)
                else:
                    waiting.add(i)
        for i, o in self.open.items():
            if o.entry["decision"] == "allowed" and not o.answered:
                self.warning(UNFINISHED, "it has no outcome from before the restart", i)
        self.open = {i: o for i, o in self.open.items() if i in waiting}

    def plan_approved(self, e, task):
        self.counts["tasks_started"] += 1
        if not e["who"]:
            self.problem(NAME, "a plan was approved by nobody")
        if not e["task"] or task:
            return self.problem(LIFETIME, "its task has no id, or one that was used before")
        task = self.tasks[e["task"]] = Task(e["who"], self.starts)
        task.records.append((self.i, self.leaf))
        try:
            task.grant = scope_list(e["detail"].get("scopes")) or None
        except Bad:
            pass
        if task.grant is None:
            self.problem(GRANT, "the plan does not say what it grants")
        task.expires = moment(e["detail"].get("expires"))
        if task.expires is None:
            self.problem(GRANT, "the plan does not say when its grant runs out")

    def needs_approval(self, e, task):
        if task is None:
            self.problem(LIFETIME, "it belongs to no task")
        elif self.live(e, task):
            self.open[self.i] = Open(e)

    def decided(self, e, task):
        if not e["who"] or e["actor"] != "person":
            self.problem(NAME, "nobody is named for the decision")
        request = self.answers(e, "needs_approval")
        if e["decision"] == "declined":
            return
        self.counts["approvals"] += 1
        if task is None or not self.live(e, task) or request is None:
            return
        task.approvals[self.i] = (e["who"], e["verb"] + " " + e["resource"], e["time"])
        self.open[self.i] = Open(e, request)
        if not say_the_same(e, request.entry):
            self.problem(SHOWN, "what was approved is not what was shown")

    def allowed(self, e, task):
        live = self.live(e, task)
        approval = None
        if e["ref"] is not None:
            approval = self.answers(e, "approved")
            if approval and not say_the_same(e, approval.answers.entry):
                self.problem(SHOWN, "what ran is not what was shown")

        if e["effect"] == "send":
            if e["actor"] == "system":
                self.problem(APPROVAL, "the system sent something by itself")
            elif e["actor"] == "person" and not e["task"]:
                if not e["who"]:
                    self.problem(NAME, "nobody is named for what a person did")
            elif not approval:
                self.problem(APPROVAL, "nobody approved it")
        if e["effect"] not in ("read", "write", "send"):
            self.problem(READABLE, "its effect is not known")

        for name, label in e["labels"].items():
            if label["trust"] == "trusted":
                continue
            if name not in DESTINATIONS and (e["effect"] != "send" or name in e["payload"]):
                continue
            if label["kind"] != "sender" or not approval:
                self.problem(ROUTING, "%s came from content" % name)

        if e["task"]:
            if live:
                if None not in (e["moment"], task.expires) and e["moment"] > task.expires + A_MINUTE:
                    self.problem(LIFETIME, "its task's grant had run out")
                if task.grant is not None:
                    self.against_grant(e, task.grant, approval)
        elif (e["tool"], e["verb"]) not in self.outside.get(e["actor"], ()):
            self.problem(GRANT, "it is not something the %s may do outside a task" % e["actor"])
        if live:
            self.open[self.i] = Open(e)

    # An action against its grant

    def against_grant(self, e, grant, approval):
        args = None  # not known
        if not is_commitment(e["args"]):
            args = {k: v for k, v in e["args"].items() if not (is_commitment(v) and v["$digest"] in NOTHING)}

        sure, unclear = [], []
        for scope in grant:
            if e["verb"] not in scope["verbs"] or not covers(scope["resource"], e["resource"]):
                continue
            found = [constraint(args, name, allowed) for name, allowed in scope["constraints"].items()]
            if FAILS in found:
                continue
            if any(name in DESTINATIONS for name in scope["constraints"]):
                if any(name in DESTINATIONS and name not in scope["constraints"] and v not in (None, "", [])
                       for name, v in (args or {}).items()):
                    continue
            (unclear if UNCLEAR in found else sure).append(scope)

        count = sure or unclear
        if not count:
            self.problem(GRANT, "nothing in the plan covers it")
        elif not sure:
            self.warning(GRANT, "a limit in the plan cannot be checked")
        if count and all(scope["approval"] for scope in count) and not approval:
            self.problem(GRANT, "the plan says to ask first, and nobody was asked")

        for also in e["also"]:
            if not any(not scope["constraints"] and also["verb"] in scope["verbs"]
                       and covers(scope["resource"], also["resource"]) for scope in grant):
                self.problem(GRANT, "nothing in the plan covers what else it touches")

    def outcome(self, e, task):
        action = self.answers(e, "allowed")
        if action and e["decision"] == "executed" and action.entry["effect"] == "send":
            self.counts["sent_outside"] += 1
        if task and task.ended is not None:
            self.warning(LIFETIME, "it finished after its task's access ended")

    def access_ended(self, e, task):
        if task is None or task.ended is not None:
            self.problem(LIFETIME, "its task never started, or has ended before")
        else:
            task.ended = self.i
            self.counts["tasks_ended"] += 1
        self.open = {i: o for i, o in self.open.items()
                     if o.answered or o.entry["decision"] != "needs_approval" or o.entry["task"] != e["task"]}

    def denied(self, e, task):
        self.counts["refused"] += 1

    # At the end of the log

    def finish(self):
        for i, o in self.open.items():
            if o.entry["decision"] != "needs_approval" and not o.answered:
                self.warning(UNFINISHED, "nothing came of it", i)
        for task in self.tasks.values():
            if task.ended is not None and not task.receipt:
                self.warning(UNFINISHED, "its task has no receipt", task.ended)

    # ---- 8. A receipt statement in a log

    def receipt(self, value):
        try:
            st = receipt_statement(value)
        except Bad as e:
            return self.problem(READABLE, str(e))
        if moment(st["time"]) is None:
            self.problem(READABLE, "its time is not written as times are")
        task = self.tasks.get(st["task"])
        if task is None or task.receipt:
            return self.problem(MATCHES, "its task is not in the log, or has a receipt already")
        task.receipt = True
        entries = st["entries"]
        if task.ended is None:
            self.problem(MATCHES, "its task's access has not ended")
        if st["log"] != self.log_name:
            self.problem(MATCHES, "it names another log")
        if st["who"] != task.who:
            self.problem(MATCHES, "it names another person")
        within = [(i, leaf) for i, leaf in task.records if i <= entries["last"]]
        want = {"first": within[0][0] if within else 0, "last": within[-1][0] if within else 0, "count": len(within),
                "digest": digest(b"".join(leaf for _, leaf in within))}
        if entries != want:
            self.problem(MATCHES, "it is for other records than the task's")
        if task.ended is not None and task.ended > entries["last"]:
            self.problem(MATCHES, "it stops before the task did")
        seen = set()
        for a in st["approvals"]:
            if a["entry"] in seen or task.approvals.get(a["entry"]) != (a["by"], a["action"], a["time"]):
                self.problem(MATCHES, "it has an approval that the log does not have")
            seen.add(a["entry"])
        if len(st["approvals"]) < min(300, len(task.approvals)):
            self.problem(MATCHES, "it leaves out an approval")


# ---- 8. A receipt on its own

def follow_proof(index, size, leaf, proof):
    """The root that an inclusion proof leads to (RFC 9162, 2.1.3.2)."""
    if index >= size:
        raise Bad("the proof is for a record the log does not have")
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            raise Bad("the proof is too long")
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            r = node_hash(r, p)
        fn, sn = fn >> 1, sn >> 1
    if sn != 0:
        raise Bad("the proof is too short")
    return r


class Receipt:
    def __init__(self, data, key):
        self.record, gap, proof = data.partition(b"\n\n")
        if not gap or b"\n" in self.record or b"\r" in self.record:
            raise Bad("it is not a statement, an empty line and a proof")
        value = read_json(self.record)
        if type(value) is not dict or value.get("type") != RECEIPT:
            raise Bad("the statement is not one of a receipt")
        self.statement = receipt_statement(value)

        head, gap, self.note = proof.partition(b"\n\n")
        lines = head.decode("ascii", "replace").split("\n")
        if not gap or lines.pop(0) != "c2sp.org/tlog-proof@v1":
            raise Bad("there is no proof in it")
        if lines and lines[0].startswith("extra "):
            unbase64(lines.pop(0)[6:])
        if not lines or not lines[0].startswith("index "):
            raise Bad("the proof does not say which record it is for")
        self.index = decimal(lines.pop(0)[6:])
        hashes = [unbase64(line) for line in lines]
        if any(len(h) != 32 for h in hashes):
            raise Bad("the proof has something in it that is not a hash")

        self.checkpoint = Checkpoint(self.note, key)
        if follow_proof(self.index, self.checkpoint.size, leaf_hash(self.record), hashes) != self.checkpoint.root:
            raise Bad("the statement is not in the log that was signed")
        if self.statement["log"] != self.checkpoint.name:
            raise Bad("the statement names another log")


# ---- The program

def findings(found):
    return [{"record": i, "rule": rule, "what": what} for i, rule, what in found]


def replayed(name, records):
    replay = Replay(name, records)
    return dict(replay.counts, problems=findings(replay.problems), warnings=findings(replay.warnings))


def check_log(path, key, witnesses=(), older=None):
    """Everything there is to say about a log."""
    out = {"ok": False, "failures": [], "problems": [], "warnings": []}
    try:
        log = Log(path, Key(key, LOG_KEY))
    except Bad as e:
        out["failures"].append(str(e))
        return out
    out.update(replayed(log.checkpoint.name, log.records), log=log.checkpoint.name, records=log.checkpoint.size,
               root=base64.b64encode(log.checkpoint.root).decode())
    try:
        for w in witnesses:
            Witnesses(w).check(log.note)
        if older is not None:
            log.continues(older)
    except Bad as e:
        out["failures"].append(str(e))
    out["ok"] = not out["failures"] and not out["problems"]
    return out


def check_receipt(data, key, witnesses=(), log=None):
    """Everything there is to say about a receipt."""
    out = {"ok": False, "failures": [], "problems": []}
    try:
        receipt = Receipt(data, Key(key, LOG_KEY))
        out.update(log=receipt.checkpoint.name, task=receipt.statement["task"], record=receipt.index)
        for w in witnesses:
            Witnesses(w).check(receipt.note)
        if log is not None:
            whole_log = Log(log, Key(key, LOG_KEY))
            for w in witnesses:
                Witnesses(w).check(whole_log.note)
            if whole_log.records[receipt.index:receipt.index + 1] != [receipt.record]:
                raise Bad("the statement is not the record at that place in the log")
            found = replayed(whole_log.checkpoint.name, whole_log.records)
            out["problems"] = [p for p in found["problems"] if p["record"] == receipt.index]
    except Bad as e:
        out["failures"].append(str(e))
    out["ok"] = not out["failures"] and not out["problems"]
    return out


def given(argument):
    """What was given on the command line, or what is in the file it names."""
    if os.path.isfile(argument):
        with open(argument, encoding="utf-8") as f:
            return f.read().strip()
    return argument.strip()


def show(result):
    for name in ("log", "task", "records", "tasks_started", "receipts", "sent_outside", "approvals", "refused"):
        if name in result:
            print("%-14s %s" % (name.replace("_", " "), printable(str(result[name]))))
    for what in result["failures"]:
        print("FAILURE        %s" % printable(what))
    for kind in ("problems", "warnings"):
        for f in result.get(kind, []):
            print("%-14s record %d: %s: %s" % (kind[:-1], f["record"], f["rule"], printable(f["what"])))
    print("OK" if result["ok"] else "FAILED")


def printable(s):
    return "".join(c if c.isprintable() else "\\u%04x" % ord(c) for c in s)


def main():
    sys.setrecursionlimit(20000)  # records may be nested 1,000 deep
    sys.stdout.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Check a Trustcore Open activity log or receipt.")
    commands = parser.add_subparsers(dest="command", required=True)
    for name, what in (("log", "the log's directory"), ("receipt", "the receipt file")):
        c = commands.add_parser(name)
        c.add_argument("path", help=what)
        c.add_argument("--key", required=True, help="the box's public key, or a file with it")
        c.add_argument("--witness", action="append", default=[], help="a witness's public key, or a file with it or with a policy")
        c.add_argument("--json", action="store_true")
        if name == "log":
            c.add_argument("--since", metavar="FILE", help="an older checkpoint that the log has to continue")
        else:
            c.add_argument("--log", metavar="DIR", help="also check the receipt against this log")
    commands.add_parser("batch", help="answer one JSON request per line; used by the test")
    a = parser.parse_args()

    if a.command == "batch":
        for line in sys.stdin:
            ask = json.loads(line)
            if ask.get("records") is not None:  # only section 7, on these records
                result = replayed(ask["name"], [base64.b64decode(r) for r in ask["records"]])
            elif ask.get("receipt"):
                with open(ask["receipt"], "rb") as f:
                    result = check_receipt(f.read(), ask["key"], ask.get("witnesses") or (), ask.get("log"))
            else:
                older = base64.b64decode(ask["since"]) if ask.get("since") else None
                result = check_log(ask["log"], ask["key"], ask.get("witnesses") or (), older)
            print(json.dumps(result), flush=True)
        return 0

    try:
        key, witnesses = given(a.key), [given(w) for w in a.witness]
        Key(key, LOG_KEY)
        for w in witnesses:
            Witnesses(w)
        if a.command == "log":
            older = None
            if a.since:
                with open(a.since, "rb") as f:
                    older = f.read()
            result = check_log(a.path, key, witnesses, older)
        else:
            with open(a.path, "rb") as f:
                result = check_receipt(f.read(), key, witnesses, a.log)
    except (OSError, Bad) as e:
        print("trustcore_check: %s" % e, file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2)) if a.json else show(result)
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
