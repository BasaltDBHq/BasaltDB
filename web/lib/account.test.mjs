// Runs with `node --test web/lib/*.test.mjs` (make web-check). The portal's
// account check (CONTRACT.md, The portal's account check): what the pages
// send the console API, what they keep across the sign-in, and that a short
// link's request reaches the page only once the console allowed it.
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  ACCESS_NOT_LINKED,
  ACCESS_OTHER_ACCOUNT,
  ACCOUNT_TEXT,
  ALLOWED,
  AccountRefusal,
  CONSOLE_API,
  LINK_LOST,
  SIGN_IN_REQUIRED,
  SIGNIN_KEY,
  STORAGE_BLOCKED,
  UNAVAILABLE,
  accountGate,
  consoleClient,
  goSignIn,
  isAccountRefusal,
  onPortal,
  refusalOf,
  restoreLink,
  screenOf,
  signInURL,
} from "./account.js";
import { b64urlEncode } from "./codec.js";

const PORTAL = "https://portal.basaltvault.app";
const ID = "0190a8c2-1111-7000-8000-000000000000";
const ENGINE = "R68WFYxAcGgIjMENS5Oqrw";

// A ConnectRPC error body with the console's Refusal detail.
const refusal = (n) => ({ code: "unauthenticated", message: "x", details: [{ type: "basalt.console.v1.Refusal", value: b64urlEncode(new Uint8Array([8, n])) }] });

// strictStorage fails on any use but the one key's get, set and remove.
function strictStorage(initial = {}) {
  const m = new Map(Object.entries(initial));
  return {
    m,
    getItem: (k) => {
      assert.equal(k, SIGNIN_KEY);
      return m.has(k) ? m.get(k) : null;
    },
    setItem: (k, v) => {
      assert.equal(k, SIGNIN_KEY);
      m.set(k, v);
    },
    removeItem: (k) => {
      assert.equal(k, SIGNIN_KEY);
      m.delete(k);
    },
  };
}

function fakeDocument() {
  const nodes = new Map();
  const node = (id) => {
    if (!nodes.has(id)) {
      const listeners = {};
      nodes.set(id, {
        id, hidden: true, textContent: "", disabled: false, listeners,
        addEventListener: (t, fn) => { listeners[t] = fn; },
        setAttribute() {}, getAttribute: () => null,
      });
    }
    return nodes.get(id);
  };
  globalThis.document = { getElementById: node };
  return node;
}

function answering(status, body) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    return { ok: status === 200, status, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) };
  };
  return { fetch, calls };
}

test("only the portal of the build runs the check", () => {
  assert.equal(onPortal({ origin: PORTAL }), true);
  for (const origin of ["http://localhost:8787", "https://portal-staging.basaltvault.app", "https://portal.basaltvault.app.evil.test", undefined]) {
    assert.equal(onPortal({ origin }), false, String(origin));
  }
});

test("on localhost the gate is open and makes no call, reads no storage", async () => {
  const io = {
    location: { origin: "http://localhost:8787", pathname: `/approvals/${ID}`, hash: "#s=x" },
    storage: { getItem: () => assert.fail("storage read"), setItem: () => assert.fail("storage write"), removeItem: () => assert.fail("storage delete") },
    history: { replaceState: () => assert.fail("history") },
    fetch: () => assert.fail("a call to BasaltVault"),
  };
  const gate = await accountGate("approvals", io);
  assert.equal(gate.open, true);
  assert.equal(gate.portal, false);
  const load = async () => ({ req: {}, relay: { session: { engine: { engineId: ENGINE } } } });
  assert.equal(gate.guard(load), load, "the loader is not wrapped");
});

test("the sign-in names only the kind of page, and the account chooser by its one flag", () => {
  assert.equal(signInURL("approvals"), `${CONSOLE_API}/auth/google/start?return=APPROVAL`);
  assert.equal(signInURL("reverts"), `${CONSOLE_API}/auth/google/start?return=REVERT`);
  assert.equal(signInURL("plugins", true), `${CONSOLE_API}/auth/google/start?return=PLUGIN_APPROVAL&account=choose`);
  assert.equal(signInURL("register"), `${CONSOLE_API}/auth/google/start?return=PASSKEY_REGISTRATION`);
});

test("goSignIn keeps the path and the fragment in this tab only, then leaves", () => {
  const storage = strictStorage();
  const left = [];
  const location = { pathname: `/approvals/${ID}`, hash: "#2.whole-request-in-the-fragment" };
  assert.equal(goSignIn("approvals", { location, storage, navigate: (u) => left.push(u) }), "");
  assert.deepEqual(JSON.parse(storage.m.get(SIGNIN_KEY)), { path: location.pathname, fragment: location.hash });
  assert.equal(left.length, 1);
  assert.ok(!left[0].includes(ID) && !left[0].includes("whole-request"), "the address carries neither the path nor the fragment");
  const blocked = { setItem: () => { throw new Error("SecurityError"); } };
  assert.equal(goSignIn("approvals", { location, storage: blocked, navigate: () => assert.fail("left") }), STORAGE_BLOCKED);
});

test("restoreLink reads and deletes the key first, and puts back only a link of its own kind", () => {
  const own = `/approvals/${ID}`;
  const cases = [
    // [here, stored, want, restored to]
    ["/approvals/", { path: own, fragment: "#s=abc" }, "RESTORED", `${own}#s=abc`],
    ["/approvals", { path: own, fragment: "" }, "RESTORED", own],
    [own, { path: own, fragment: "#2.x" }, "RESTORED", `${own}#2.x`],
    [own, { path: `/approvals/0190a8c2-2222-7000-8000-000000000000`, fragment: "#s=abc" }, "NONE", null],
    ["/approvals/", { path: `/reverts/${ID}`, fragment: "#s=abc" }, LINK_LOST, null],
    ["/approvals/", { path: "//evil.test/approvals/x", fragment: "#s=abc" }, LINK_LOST, null],
    ["/approvals/", { path: own, fragment: "s=no-hash" }, LINK_LOST, null],
    ["/approvals/", { path: own, fragment: "#a b" }, LINK_LOST, null],
    ["/approvals/", null, LINK_LOST, null],
    [own, null, "NONE", null],
    ["/passkeys/register", { path: "/passkeys/register", fragment: "#r" }, "RESTORED", "/passkeys/register#r"],
  ];
  for (const [here, kept, want, to] of cases) {
    const name = here.startsWith("/passkeys") ? "register" : "approvals";
    const storage = strictStorage(kept === null ? {} : { [SIGNIN_KEY]: JSON.stringify(kept) });
    const moved = [];
    const got = restoreLink(name, { location: { pathname: here }, storage, history: { replaceState: (_s, _t, u) => moved.push(u) } });
    assert.equal(got, want, `${here} ${JSON.stringify(kept)}`);
    assert.equal(storage.m.size, 0, "the key is gone whatever it held");
    assert.deepEqual(moved, to === null ? [] : [to]);
  }
});

test("the refusal is read from the detail's bytes; anything else is not available", () => {
  assert.equal(refusalOf(refusal(1)), SIGN_IN_REQUIRED);
  assert.equal(refusalOf(refusal(2)), SIGN_IN_REQUIRED, "an expired sign-in signs in again");
  assert.equal(refusalOf(refusal(7)), ACCESS_OTHER_ACCOUNT);
  assert.equal(refusalOf(refusal(13)), ACCESS_NOT_LINKED);
  // Standard base64 with padding reads the same.
  assert.equal(refusalOf({ details: [{ type: "basalt.console.v1.Refusal", value: "CA0=" }] }), ACCESS_NOT_LINKED);
  for (const body of [null, {}, refusal(10), refusal(11), { details: [{ type: "other", value: "CAE" }] }, { details: [{ type: "basalt.console.v1.Refusal", value: "!!" }] }]) {
    assert.equal(refusalOf(body), UNAVAILABLE, JSON.stringify(body));
  }
});

test("the check sends the engine id and the agent and nothing else, with the browser's credentials", async () => {
  const c = answering(200, { email: "ana@example.com" });
  assert.deepEqual(await consoleClient(c.fetch).check(ENGINE, "bot"), { reason: ALLOWED, email: "ana@example.com" });
  assert.equal(c.calls[0].url, `${CONSOLE_API}/basalt.console.v1.PortalService/CheckPortalAccess`);
  assert.equal(c.calls[0].init.method, "POST");
  assert.equal(c.calls[0].init.credentials, "include");
  assert.deepEqual(JSON.parse(c.calls[0].init.body), { engineId: ENGINE, agent: "bot" });
  assert.deepEqual(Object.keys(c.calls[0].init.headers).sort(), ["connect-protocol-version", "content-type"]);
});

test("the longest name a setup code carries is sent, and one more is not", async () => {
  const longest = "a" + "b".repeat(54);
  const c = answering(200, { email: "a@b" });
  assert.deepEqual(await consoleClient(c.fetch).check(ENGINE, longest), { reason: "ALLOWED", email: "a@b" });
  assert.equal(JSON.parse(c.calls[0].init.body).agent, longest);
  assert.deepEqual(await consoleClient(c.fetch).check(ENGINE, longest + "b"), { reason: ACCESS_NOT_LINKED });
  assert.equal(c.calls.length, 1);
});

test("a name no setup code carries is not linked, and is not sent", async () => {
  const c = answering(200, { email: "a@b" });
  for (const [engine, agent] of [[ENGINE, "Bot"], [ENGINE, "agent:bot"], [ENGINE, ""], ["short", "bot"], [undefined, "bot"]]) {
    assert.deepEqual(await consoleClient(c.fetch).check(engine, agent), { reason: ACCESS_NOT_LINKED });
  }
  assert.equal(c.calls.length, 0);
});

test("a console that holds the call is not available, not a blank page", async () => {
  const hung = () => new Promise(() => {});
  assert.deepEqual(await consoleClient(hung, { timeoutMs: 5 }).session(), { reason: UNAVAILABLE });
  assert.deepEqual(await consoleClient(hung, { timeoutMs: 5 }).check(ENGINE, "bot"), { reason: UNAVAILABLE });
});

test("no answer, a broken answer or an answer without an email is never allowed", async () => {
  const down = async () => { throw new TypeError("Failed to fetch"); };
  assert.deepEqual(await consoleClient(down).session(), { reason: UNAVAILABLE });
  assert.deepEqual(await consoleClient(answering(200, "not json").fetch).session(), { reason: UNAVAILABLE });
  assert.deepEqual(await consoleClient(answering(200, {}).fetch).session(), { reason: UNAVAILABLE });
  assert.deepEqual(await consoleClient(answering(502, "<html>").fetch).session(), { reason: UNAVAILABLE });
  assert.deepEqual(await consoleClient(answering(401, refusal(1)).fetch).session(), { reason: SIGN_IN_REQUIRED });
});

// portalIO is a page on the portal whose console answers session and check.
function portalIO({ session = { status: 200, body: { email: "ana@example.com" } }, check } = {}) {
  const calls = [];
  const fetch = async (url, init) => {
    calls.push({ url, init });
    const a = url.endsWith("/CheckPortalAccess") ? check : session;
    return { ok: a.status === 200, status: a.status, text: async () => JSON.stringify(a.body) };
  };
  return {
    calls,
    location: { origin: PORTAL, pathname: `/approvals/${ID}`, hash: "#s=AAAAAAAAAAAAAAAAAAAAAA" },
    storage: strictStorage(),
    history: { replaceState: () => {} },
    navigate: () => {},
    reload: () => {},
    fetch,
  };
}

// shortLink is a loader's answer for a short link: the request, and a
// session to the engine that records whether it was closed.
function shortLink() {
  const session = { engine: { engineId: ENGINE }, closed: false, close() { this.closed = true; } };
  return { req: { binding: { agent: "agent:bot" } }, relay: { session } };
}

test("a short link's request reaches the page only after the console allowed it", async () => {
  const node = fakeDocument();
  let answer;
  const io = portalIO({ check: { status: 200, body: { email: "ana@example.com" } } });
  const plain = io.fetch;
  io.fetch = async (url, init) => {
    if (url.endsWith("/CheckPortalAccess")) await new Promise((resolve) => { answer = resolve; });
    return plain(url, init);
  };
  const gate = await accountGate("approvals", io);
  assert.equal(gate.open, true);
  const loaded = shortLink();
  let given = null;
  const run = gate.guard(async () => loaded, (r) => r.binding.agent.slice("agent:".length))("#s=x").then((out) => { given = out; });
  while (answer === undefined) await new Promise((r) => setTimeout(r, 1));
  assert.equal(given, null, "nothing given to the page before the answer");
  answer();
  await run;
  assert.equal(given, loaded);
  assert.deepEqual(JSON.parse(io.calls.at(-1).init.body), { engineId: ENGINE, agent: "bot" });
  assert.equal(node("account-who").textContent, "ana@example.com");
  assert.equal(node("account-bar").hidden, false);
});

test("each refusal of a short link closes its session and shows its own screen", async () => {
  for (const [n, reason, title] of [
    [1, SIGN_IN_REQUIRED, ACCOUNT_TEXT.signIn.title],
    [7, ACCESS_OTHER_ACCOUNT, ACCOUNT_TEXT.otherAccount.title],
    [13, ACCESS_NOT_LINKED, ACCOUNT_TEXT.notLinked.title],
  ]) {
    const node = fakeDocument();
    const gate = await accountGate("approvals", portalIO({ check: { status: 401, body: refusal(n) } }));
    const loaded = shortLink();
    const err = await gate.guard(async () => loaded, () => "bot")("#s=x").then(() => assert.fail("allowed"), (e) => e);
    assert.ok(isAccountRefusal(err));
    assert.equal(err.reason, reason);
    assert.equal(loaded.relay.session.closed, true, "the session to the engine is closed");
    node("main").hidden = true;
    gate.refuse(err);
    assert.equal(node("account-gate").hidden, false);
    assert.equal(node("account-title").textContent, title);
    assert.equal(node("main").hidden, true);
    assert.equal(node("account-signin").hidden, reason !== SIGN_IN_REQUIRED);
    assert.equal(node("account-other").hidden, reason !== ACCESS_OTHER_ACCOUNT);
    if (reason === ACCESS_OTHER_ACCOUNT) assert.equal(node("account-email").textContent, "Signed in as ana@example.com");
  }
});

test("Use another account signs out, then signs in with the account chooser", async () => {
  const node = fakeDocument();
  const io = portalIO();
  const left = [];
  io.navigate = (u) => left.push(u);
  const gate = await accountGate("reverts", io);
  gate.refuse(new AccountRefusal(ACCESS_OTHER_ACCOUNT));
  await node("account-other").listeners.click();
  assert.match(io.calls.at(-1).url, /\/SignOutPortal$/);
  assert.deepEqual(left, [`${CONSOLE_API}/auth/google/start?return=REVERT&account=choose`]);
  assert.ok(io.storage.m.has(SIGNIN_KEY));
});

test("a long link, a file or a paste is given to the page with the session alone", async () => {
  fakeDocument();
  const io = portalIO({ check: { status: 500, body: {} } });
  const gate = await accountGate("approvals", io);
  const long = { req: { binding: {} }, relay: null };
  assert.equal(await gate.guard(async () => long, () => "bot")("#2.x"), long);
  assert.equal(io.calls.length, 1, "GetPortalSession only");
});

test("a withdrawn request's line from the engine is not shown before a check", async () => {
  fakeDocument();
  const gate = await accountGate("approvals", portalIO());
  const err = Object.assign(new Error("withdrawn"), { name: "RelayError", reason: "WITHDRAWN", personMessage: "The agent withdrew this request: drop table users. Nothing changed." });
  const got = await gate.guard(async () => { throw err; }, () => "bot")("#s=x").catch((e) => e);
  assert.equal(got.personMessage, "");
});

test("every screen has words, and none names another account", () => {
  for (const reason of [SIGN_IN_REQUIRED, ACCESS_OTHER_ACCOUNT, ACCESS_NOT_LINKED, UNAVAILABLE, LINK_LOST]) {
    const s = screenOf("approvals", reason, "ana@example.com");
    assert.ok(s.title !== "", reason);
  }
  assert.equal(screenOf("approvals", UNAVAILABLE).title, "BasaltVault sign-in is not available right now. Try again in a moment.");
  assert.equal(screenOf("approvals", UNAVAILABLE).retry, true);
  assert.equal(screenOf("register", SIGN_IN_REQUIRED).text, ACCOUNT_TEXT.signIn.registerText);
  for (const text of Object.values(ACCOUNT_TEXT).flatMap((v) => (typeof v === "object" ? Object.values(v) : [v])).filter((v) => typeof v === "string")) {
    assert.doesNotMatch(text, /plan|price|pay|billing/i, text);
  }
});

// Every gated page runs the gate before it loads anything, and a page with
// a short link passes its loader through the guard with the agent that
// asked: the approval's agent, a revert's or a plugin approval's
// requestedBy.
test("the four pages run the check before they load, and guard their loader", async () => {
  const { readFileSync } = await import("node:fs");
  const pages = {
    "approve.js": ["approvals", "r.binding.agent"],
    "revert.js": ["reverts", "r.binding.requestedBy"],
    "plugin.js": ["plugins", "r.binding.requestedBy"],
    "register.js": ["register", null],
  };
  for (const [file, [name, agent]] of Object.entries(pages)) {
    const src = readFileSync(new URL(file, import.meta.url), "utf8");
    const main = src.slice(src.indexOf("function main("));
    const gate = main.indexOf(`await accountGate("${name}")`);
    assert.ok(gate >= 0, `${file} runs accountGate("${name}")`);
    assert.ok(main.indexOf("if (!account.open) return;") > gate, `${file} stops when the gate is closed`);
    const load = main.indexOf("loadOrPaste(");
    assert.ok(load > gate, `${file} loads after the gate`);
    if (agent === null) continue;
    assert.match(src, /async function loadRequest\(hash, keep = \(s\) => s\)/, `${file} tells the guard of its session`);
    assert.match(src, /const session = keep\(await openSession\(pageTransport\(\), /, `${file} hands the guard the session it opens`);
    assert.ok(main.includes(`loadOrPaste(account.guard(loadRequest, (r) => agentName(${agent})), describe)`), `${file} guards its loader`);
    assert.match(main, /if \(isAccountRefusal\(err\)\) \{\n\s+account\.refuse\(err\);\n\s+return;/, `${file} shows a refusal's screen`);
  }
});

// A short link's session that ends with no request to check is closed,
// whatever ended it.
function openedSession() {
  return { engine: { engineId: ENGINE }, closed: false, close() { this.closed = true; } };
}

test("a short link the plugin page refuses closes its session and shows nothing, not the request", async () => {
  fakeDocument();
  const io = portalIO({ check: { status: 200, body: { email: "ana@example.com" } } });
  const gate = await accountGate("plugins", io);
  const session = openedSession();
  // The plugin page's loader answers { refused } for a link it refuses for
  // what the engine sent (another kind, settings that do not match).
  const load = async (_hash, keep) => {
    keep(session);
    return { refused: Object.assign(new Error("WRONG_KIND"), { name: "PluginLinkError" }) };
  };
  const err = await gate.guard(load, () => "bot")("#s=AAAAAAAAAAAAAAAAAAAAAA").then(() => assert.fail("given to the page"), (e) => e);
  assert.ok(isAccountRefusal(err));
  assert.equal(err.reason, UNAVAILABLE);
  assert.equal(session.closed, true);
  assert.equal(io.calls.length, 1, "no CheckPortalAccess without a request");
  // A short link whose loader never opened a session is held the same way.
  const none = await gate.guard(async () => ({ refused: new Error("x") }), () => "bot")("#s=AAAAAAAAAAAAAAAAAAAAAA").catch((e) => e);
  assert.equal(none.reason, UNAVAILABLE);
  // A long link the page refuses is the page's own error, as before.
  const long = { refused: new Error("x") };
  assert.equal(await gate.guard(async () => long, () => "bot")("#2.x"), long);
});

test("an engine answer before the check (expired, decided, not found, another id) closes the session and shows its state", async () => {
  fakeDocument();
  const gate = await accountGate("approvals", portalIO());
  for (const code of ["APPROVAL_EXPIRED", "APPROVAL_INVALID", "NOT_FOUND", "ANOTHER_ID"]) {
    const session = openedSession();
    const sent = Object.assign(new Error("x"), { name: "RelayError", code, personMessage: "This approval expired." });
    const load = async (_hash, keep) => {
      keep(session);
      throw sent;
    };
    const err = await gate.guard(load, () => "bot")("#s=AAAAAAAAAAAAAAAAAAAAAA").catch((e) => e);
    assert.equal(err, sent, code);
    assert.equal(err.personMessage, "This approval expired.", "a state's fixed words still show");
    assert.equal(session.closed, true, code);
  }
});
