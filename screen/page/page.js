// Copyright 2026 The Trustcore Authors
// SPDX-License-Identifier: Apache-2.0

// The approval screen. Every name and value it shows was chosen by an agent
// or a file, so all of it is put on the page as text and never as markup.
"use strict";

const EVERY = 2000; // how often to ask the broker what is waiting, in ms
const SETTLE = 1000; // how long a new request is on screen before it can be answered

const $ = (id) => document.getElementById(id);
const cards = new Map(); // approval id -> its card
const done = new Set(); // approval ids answered from this page
let code = "";
let timer = 0;
let ending = false; // the "end the grant?" question is on screen
let grantShown = null; // what the grant section was last drawn from

// make builds one element. Strings become text.
function make(tag, props, ...children) {
  const el = Object.assign(document.createElement(tag), props);
  el.append(...children);
  return el;
}

async function call(method, path, body) {
  const res = await fetch(path, {
    method,
    cache: "no-store",
    headers: { Authorization: "Bearer " + code },
    body: body && JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw Object.assign(new Error(data.error), { status: res.status });
  return data;
}

// ---- the code

// The code is kept for this tab only, so that reloading the page does not
// ask again. It stops working when the command in the terminal stops.
function lock(why) {
  clearTimeout(timer);
  sessionStorage.removeItem("code");
  code = "";
  $("app").hidden = true;
  $("lock").hidden = false;
  $("lock-error").textContent = why || "";
  document.title = "Approvals";
  $("code").focus();
}

$("unlock").addEventListener("submit", (e) => {
  e.preventDefault();
  code = $("code").value.trim();
  // A header can carry plain characters only. Anything else is a wrong code.
  if (!/^[\x21-\x7e]+$/.test(code)) return lock("That is not the code in the terminal.");
  refresh();
});

// ---- keeping up with the broker

async function refresh() {
  clearTimeout(timer);
  try {
    const state = await call("GET", "/state");
    sessionStorage.setItem("code", code);
    $("code").value = "";
    $("lock").hidden = true;
    $("app").hidden = false;
    online(null);
    draw(state);
  } catch (err) {
    if (err.status === 401) return lock(err.message);
    if ($("app").hidden) return lock(err.status ? err.message : "The screen is not running. Start it again in the terminal.");
    online(err.status ? "The broker is not answering: " + err.message
      : "This screen has stopped. Start it again in the terminal with: trustcore-broker screen");
  }
  timer = setTimeout(refresh, EVERY);
}

// online shows or clears the banner. While the broker cannot be reached,
// what is on the page may be out of date, so nothing can be answered.
function online(problem) {
  $("offline").hidden = !problem;
  if ($("offline").textContent !== (problem || "")) $("offline").textContent = problem || "";
  document.body.classList.toggle("stale", !!problem);
  for (const c of cards.values()) c.arm();
}

function when(time) {
  const t = new Date(time);
  const day = t.toDateString() === new Date().toDateString() ? {} : { weekday: "long" };
  return t.toLocaleString([], { ...day, hour: "numeric", minute: "2-digit" });
}

function draw(state) {
  $("who").textContent = state.you ? "Your answers are recorded as " + state.you : "";
  $("log").textContent = "Every answer is written to the signed log " + state.origin + ".";
  const w = state.witness;
  $("witness").hidden = !w;
  if (w) {
    $("witness").className = w.enough ? "" : "error";
    $("witness").textContent = (w.enough ? "" : "The log is not countersigned as it should be. ") + w.lines.join(". ") + ".";
  }

  // A request keeps its place from the moment it appears. New ones go
  // underneath, so a button never moves under the pointer.
  const waiting = new Set(state.pending.map((p) => p.id));
  for (const [id, c] of cards) {
    if (!waiting.has(id) && !c.busy) {
      drop(id, c.title, "No longer waiting. It was answered somewhere else, or the grant ended.");
    }
  }
  for (const p of state.pending) {
    // An answer can overtake a reply that was already on its way here.
    if (!cards.has(p.id) && !done.has(p.id)) add(p);
  }
  count();
  drawGrant(state.active);
}

function count() {
  const n = cards.size;
  const title = n === 0 ? "Nothing is waiting for you" : n === 1 ? "1 request is waiting for you" : n + " requests are waiting for you";
  if ($("waiting-title").textContent !== title) $("waiting-title").textContent = title;
  $("quiet").hidden = n > 0;
  document.title = n ? "(" + n + ") Approvals" : "Approvals";
}

// ---- one request

function add(p) {
  const exact = /^(sha-?256|file|path)/i;
  const list = make("dl", {});
  for (const f of p.fields || []) {
    list.append(make("dt", {}, f.label), make("dd", { className: exact.test(f.label) ? "exact" : "" }, f.value));
  }
  const approve = make("button", { className: "primary", type: "button" }, "Approve");
  const decline = make("button", { type: "button" }, "Decline");
  const problem = make("p", { className: "error" });
  problem.setAttribute("role", "alert");
  const more = make("p", { className: "more", hidden: true });
  const el = make("article", { className: "card" },
    make("h3", {}, p.title), list,
    make("p", { className: "note" }, "Asked at " + when(p.asked) + ". Why it needs you: " + p.why + "." +
      (p.reversible ? "" : " Once approved, it cannot be taken back.")),
    more, problem, make("div", { className: "actions" }, approve, decline));

  const card = {
    el, title: p.title, busy: false, settled: false,
    arm() {
      approve.disabled = decline.disabled = this.busy || !this.settled || document.body.classList.contains("stale");
      // What matters may be at the end of a long text, so say that it goes on.
      more.hidden = true;
      for (const d of list.querySelectorAll("dd")) {
        const long = d.scrollHeight > d.clientHeight + 2;
        if (long) d.tabIndex = 0; // so that the arrow keys can scroll it
        if (!long || !more.hidden) continue;
        more.textContent = d.previousSibling.textContent + " is longer than its box shows: " +
          d.textContent.length.toLocaleString() + " characters in all. Scroll inside the box to read the rest.";
        more.hidden = false;
      }
    },
  };
  const answer = async (path) => {
    card.busy = true;
    problem.textContent = "";
    card.arm();
    try {
      const a = await call("POST", path, { id: p.id });
      done.add(p.id);
      drop(p.id, p.title, outcome(a) + " Log record " + a.entry + ".");
      count();
    } catch (err) {
      // Whether the answer arrived is not known. The next refresh shows
      // whether the request is still waiting.
      if (err.status === 401) return lock(err.message);
      problem.textContent = "Your answer may not have been received: " + (err.status ? err.message : "the screen did not respond.");
    }
    card.busy = false;
    card.arm();
  };
  approve.addEventListener("click", () => answer("/approve"));
  decline.addEventListener("click", () => answer("/decline"));
  cards.set(p.id, card);
  $("waiting").append(el);
  card.arm();
  setTimeout(() => { card.settled = true; card.arm(); }, SETTLE);
}

function outcome(a) {
  switch (a.status) {
    case "executed": return "Approved, and it ran: " + a.reason + ".";
    case "declined": return "Declined. Nothing happened.";
    case "failed": return "Approved, but it did not go through: " + a.reason + ".";
  }
  return "It did not go through: " + a.reason + ".";
}

function drop(id, title, how) {
  const c = cards.get(id);
  if (!c) return;
  cards.delete(id);
  c.el.remove();
  $("answered-section").hidden = false;
  $("answered").prepend(make("li", {}, title, make("span", { className: "how" }, how)));
}

// ---- the grant

function drawGrant(active) {
  const now = JSON.stringify([active, ending]);
  if (now === grantShown) return; // leave the buttons alone while nothing changed
  grantShown = now;
  const box = $("grant");
  if (!active) {
    ending = false;
    box.replaceChildren(make("p", {}, "Nothing. A person opens folders with: trustcore-broker grant"));
    return;
  }
  const redraw = (e) => { ending = e; drawGrant(active); };
  const button = (label, act, primary) => {
    const b = make("button", { type: "button", className: primary ? "primary" : "" }, label);
    b.addEventListener("click", act);
    return b;
  };
  const end = async () => {
    try {
      await call("POST", "/end");
    } catch (err) {
      if (err.status === 401) return lock(err.message);
    }
    ending = false;
    refresh();
  };
  box.replaceChildren(
    make("p", {}, "Opened by " + active.who + ", until " + when(active.until) + "." + (active.request ? " For: " + active.request : "")),
    make("ul", {}, ...active.allowed.map((a) => make("li", {}, "May " + a))),
    ending
      ? make("div", {}, make("p", {}, "End it now? The agent loses all access, and anything still waiting is cancelled."),
          make("div", { className: "actions" }, button("End the grant", end, true), button("Keep it open", () => redraw(false))))
      : button("End the grant", () => redraw(true)));
}

// ---- start

code = sessionStorage.getItem("code") || "";
if (code) refresh();
else lock();
