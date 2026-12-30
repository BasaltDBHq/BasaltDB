// Runs with `node --test web/lib/*.test.mjs` (make web-check). The connect
// page against a fake of the connect service: the fixed order, the screens,
// the requests it sends, what it shows, and that the admin connection
// string goes only into the CheckSetup and RunSetup bodies.
import { NOT_A_URL } from "./page.js";
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";

import { b64urlDecode, b64urlEncode } from "./codec.js";
// Loaded before any document exists, so the page does not start itself.
import {
  CONNECT_SERVICE,
  Flow,
  LATE_MS,
  WATCH_MS,
  Labels,
  MAX_LABELS,
  NOT_POSTGRES,
  Refusal,
  SERVICE_PATH,
  WAITLIST,
  answersFor,
  call,
  compareCheckCodes,
  reachText,
  fingerprintText,
  trustRootFrom,
  databaseView,
  passkeyCheckCode,
  readCode,
  refusalFrom,
  refusalText,
  restNote,
  start,
  tableRows,
  expiryCountdown,
  openLinkMessage,
} from "./connect.js";
import { REMOVAL_TEXT, RemoveFlow, WAIT_MS, computerLine, relayDone, removalCode, removalItems, removeButtonText } from "./remove.js";
import { ACCOUNT_TEXT, GOOGLE_AUTHORIZE, SIGNIN_KEY, accessOf, beginSignIn, canonicalFingerprint, collectRefusalText, completeSignIn, displayFingerprint, linkRefusalText, summaryNetwork } from "./signin.js";

// A string box checks by itself: fire its input and let the page's timer
// (0 ms in these tests) and the answer run.
const submit = async (node) => {
  node.fire("paste");
  node.fire("input", { inputType: "insertFromPaste" });
  await new Promise((resolve) => setTimeout(resolve, 5));
};

const PORTAL = "https://portal.basaltvault.app";
// Built in parts so no whole credential-shaped URL sits in the source.
const MARKER = ["postgresql://admin", "Marker-7f3a9c-secret@db.example.com:5432/app"].join(":");
const CODE = "basalt-setup.1.eyJmb3JtYXQiOjF9.AbCdEf";
const HTML = readFileSync(new URL("../connect/index.html", import.meta.url), "utf8");

// The P-256 base point, the contract's check code vector.
const X = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296";
const Y = "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
const BASE_POINT_CODE = "dbf5 ff76 2025 209d d866";
const fromHex = (h) => Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16));
const SPKI = new Uint8Array([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
  ...fromHex(X),
  ...fromHex(Y),
]);

// ---- A small DOM: what the page uses of it, nothing more. ----

class Node {
  constructor(tag, id = "") {
    this.tagName = tag.toUpperCase();
    this.id = id;
    this.children = [];
    this.hidden = false;
    this.disabled = false;
    this.value = "";
    this.checked = false;
    this.className = "";
    this.attrs = {};
    this.handlers = {};
    this._text = "";
  }
  get textContent() {
    return this._text + this.children.map((c) => c.textContent).join("");
  }
  set textContent(v) {
    this.children = [];
    this._text = String(v);
  }
  get firstChild() {
    return this.children[0] ?? null;
  }
  appendChild(c) {
    this.children.push(c);
    return c;
  }
  removeChild(c) {
    this.children = this.children.filter((x) => x !== c);
    return c;
  }
  setAttribute(k, v) {
    this.attrs[k] = String(v);
  }
  getAttribute(k) {
    return this.attrs[k] ?? null;
  }
  addEventListener(type, fn) {
    this.handlers[type] = fn;
  }
  click() {
    return this.handlers.click?.();
  }
  fire(type, ev) {
    return this.handlers[type]?.(ev);
  }
  *walk() {
    yield this;
    for (const c of this.children) yield* c.walk();
  }
}

// The page's elements with an id, their tag and whether they start hidden,
// read from the real page.
const PAGE = (() => {
  const body = HTML.slice(HTML.indexOf("<body"));
  const out = new Map();
  for (const m of body.matchAll(/<([a-z0-9]+) id="([^"]+)"([^>]*)>/g)) out.set(m[2], { tag: m[1], hidden: /\shidden(\s|>|$)/.test(m[3] + ">") });
  return out;
})();

test("every element with an id names it first, so the fake document has them all", () => {
  const ids = [...HTML.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  assert.deepEqual([...PAGE.keys()].sort(), [...new Set(ids)].sort());
  assert.equal(ids.length, new Set(ids).size, "no id twice");
});

function fakeDocument() {
  const nodes = {};
  for (const [id, { tag, hidden }] of PAGE) {
    nodes[id] = new Node(tag, id);
    nodes[id].hidden = hidden;
  }
  nodes["database-url"].type = "password";
  globalThis.document = {
    getElementById: (id) => {
      assert.ok(nodes[id], `no element ${id}`);
      return nodes[id];
    },
    createElement: (tag) => new Node(tag),
  };
  return nodes;
}

// everything is every text and value on the page.
function everything(nodes) {
  const out = [];
  for (const root of Object.values(nodes)) for (const n of root.walk()) out.push(n._text, String(n.value), ...Object.values(n.attrs));
  return out.join("\n");
}

// shown is the one screen that is not hidden.
function shown(nodes) {
  const on = [...PAGE.keys()].filter((id) => id.startsWith("s-") && !nodes[id].hidden);
  assert.equal(on.length, 1, `screens shown: ${on}`);
  return on[0];
}

function find(root, pred) {
  for (const n of root.walk()) if (pred(n)) return n;
  return null;
}

// ---- A fake connect service. ----

function challenge() {
  return {
    challenge: b64urlEncode(new Uint8Array(32).fill(7)),
    userId: b64urlEncode(new Uint8Array(16).fill(9)),
    userName: "bot@db.example.com",
    displayName: "BasaltDB approvals",
    expiresAt: "2026-11-20T10:15:00Z",
    mac: "opaque-mac",
  };
}

// summary is a code with a target and write/read lists; connectOnly is a
// connect-only code with allTables.
function summary(kind) {
  return {
    setupId: "0199c0de-0000-7000-8000-000000000001",
    kind,
    agent: kind === "UPGRADE" ? "" : "familite-bot",
    role: kind === "UPGRADE" ? "" : "basalt_agent_familite_bot",
    prefix: "basalt",
    target: { host: "db.example.com", port: 5432, database: "app" },
    write: ["public.leads"],
    read: ["public.notes"],
    expiresAt: "2026-11-21T10:00:00Z",
    fingerprint: "3f9a 21c0 7d44 e1b2 90ac",
    lines: ["This creates the database access familite-bot (role basalt_agent_familite_bot)."],
  };
}

function connectOnly(kind = "INSTALL") {
  const s = summary(kind);
  delete s.target;
  delete s.write;
  delete s.read;
  s.allTablesSchemas = ["public"];
  return s;
}

// keepGrants is a connect-only AGENT code that names no tables: it keeps
// the role's grants, or, when the role is gone or holds no table, the
// service answers ticked and lists the tables of public.
function keepGrants() {
  const s = connectOnly("AGENT");
  delete s.allTablesSchemas;
  return s;
}

const SUPABASE = { host: "aws-0-eu-central-1.pooler.supabase.com", port: 5432, database: "postgres", tenant: "abcdwxyzqrstuvwxyz01" };
const PREVIEW_TICKET = "preview-ticket-Q7x";
const SETUP_TICKET = "setup-ticket-Z9k";

function connectOnlyCheck(extra = {}) {
  return {
    questions: [
      { kind: "ROW_LEVEL_SECURITY", table: "public.users", text: "q1", choices: ["ALL_ROWS", "NONE"] },
      { kind: "ROW_LEVEL_SECURITY", table: "public.payments", text: "q2", choices: ["ALL_ROWS", "NONE"] },
    ],
    passkeyNeeded: true,
    notes: ["Statement timeout now in force: 5000 ms."],
    database: SUPABASE,
    tables: ["public.logs", "public.payments", "public.users"],
    readOnly: ["public.logs"],
    excluded: [{ table: "public.audit", owner: "supabase_admin" }],
    columns: [
      { table: "public.users", column: "email" },
      { table: "public.users", column: "phone" },
      { table: "public.users", column: "password_hash", class: "SECRET" },
      { table: "public.users", column: "created_at", class: "PUBLIC" },
      { table: "public.payments", column: "card_last4" },
      { table: "public.logs", column: "line", class: "FREE_TEXT" },
      { table: "public.logs", column: "at" },
    ],
    ticket: PREVIEW_TICKET,
    ticked: true,
    ...extra,
  };
}

function refusalBody(code, reason, message, retryAfterSeconds, trustRoot) {
  const debug = { reason, message };
  if (retryAfterSeconds) debug.retryAfterSeconds = retryAfterSeconds;
  if (trustRoot) debug.trustRoot = trustRoot;
  return JSON.stringify({ code, message, details: [{ type: "basalt.connect.v1.Refusal", value: "AAAA", debug }] });
}

// service answers each method with its handler's { status, body } and
// keeps every call: the method and the request body as sent.
function service(handlers) {
  const calls = [];
  const fetchFn = async (url, init) => {
    assert.ok(url.startsWith(CONNECT_SERVICE + SERVICE_PATH), url);
    const method = url.slice((CONNECT_SERVICE + SERVICE_PATH).length);
    calls.push({ method, url, init, body: JSON.parse(init.body), raw: init.body });
    const h = handlers[method];
    assert.ok(h, `unexpected call ${method}`);
    const { status = 200, body } = await h(JSON.parse(init.body));
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
  };
  return { calls, fetchFn, methods: () => calls.map((c) => c.method) };
}

function credentials() {
  const log = [];
  return {
    log,
    create: async (opts) => {
      log.push({ op: "create", opts });
      return {
        rawId: new Uint8Array([1, 2, 3, 4]).buffer,
        response: {
          clientDataJSON: new Uint8Array([123, 125]).buffer,
          getPublicKey: () => SPKI.buffer.slice(0),
          getAuthenticatorData: () => new Uint8Array(37).buffer,
          getPublicKeyAlgorithm: () => -7,
        },
        getClientExtensionResults: () => ({ prf: { enabled: true } }),
      };
    },
    get: async (opts) => {
      log.push({ op: "get", opts });
      return {};
    },
  };
}

const CRED_ID = b64urlEncode(new Uint8Array([1, 2, 3, 4]));

// guardStorage fails the test if the page touches web storage, with one
// exception: the session storage key of the sign-in, which every setup code
// may use (getItem, setItem and removeItem of SIGNIN_KEY). log is every use
// of it.
function guardStorage() {
  globalThis.localStorage = new Proxy({}, { get: () => assert.fail("the page used local storage") });
  const kept = new Map();
  const log = [];
  const allowed = (k) => {
    if (k !== SIGNIN_KEY) assert.fail(`the page used the session storage key ${k}`);
  };
  const store = {
    getItem: (k) => {
      allowed(k);
      log.push(["get", k]);
      return kept.has(k) ? kept.get(k) : null;
    },
    setItem: (k, v) => {
      allowed(k);
      log.push(["set", k, String(v)]);
      kept.set(k, String(v));
    },
    removeItem: (k) => {
      allowed(k);
      log.push(["remove", k]);
      kept.delete(k);
    },
  };
  globalThis.sessionStorage = new Proxy(store, {
    get: (t, prop) => {
      if (!Object.hasOwn(t, prop)) assert.fail(`the page used sessionStorage.${String(prop)}`);
      return t[prop];
    },
  });
  return { kept, log };
}

// clock is a fake time: sleep moves it on at once.
function clock() {
  const c = { t: 0, slept: 0 };
  c.sleep = async (ms) => {
    c.t += ms;
    c.slept++;
  };
  c.now = () => c.t;
  return c;
}

// env is a page built without a Google client id: a code that is not
// web-only goes on without a sign-in, as the connect service accepts until
// it requires one. webEnv (below) is a page with one, where every code
// signs in first.
function env(fetchFn, creds = credentials(), hash = `#${CODE}`) {
  const c = clock();
  return { location: { origin: PORTAL, hash }, fetch: fetchFn, credentials: creds, sleep: c.sleep, now: c.now, clock: c, checkDelayMs: 0, googleClientId: "" };
}

// through takes the page from the link to the paste step.
async function toPaste(nodes, e) {
  const out = start(e);
  await out.ready;
  assert.equal(shown(nodes), "s-bot");
  await nodes["same-code"].click();
  assert.equal(shown(nodes), "s-passkey");
  await nodes["passkey-go"].click();
  assert.equal(shown(nodes), "s-paste");
  return out;
}

// paste sends the string, then answers Yes on the confirm step when the
// service signed in (a step that also trusts a certificate, with its
// fingerprint under Details, is left for the test to answer).
async function paste(nodes, value = MARKER) {
  nodes["database-url"].value = value;
  await submit(nodes["database-url"]);
  if (shown(nodes) === "s-confirm" && nodes["confirm-details"].hidden) await nodes["confirm-go"].click();
}

// facts are the confirm step's rows, as "label: value".
const facts = (nodes) => nodes["confirm-facts"].children.map((r) => r.children.map((c) => c.textContent).join(": "));

// ---- Units ----

test("the check code of the P-256 base point is the contract's", async () => {
  assert.equal(await passkeyCheckCode(SPKI), BASE_POINT_CODE);
});

test("the setup code is read from a fragment or a whole pasted message", () => {
  assert.equal(readCode(CODE), CODE);
  assert.equal(readCode(`Open https://portal.basaltvault.app/connect#${CODE} and check the fingerprint.`), CODE);
  assert.equal(readCode(`basalt-setup.1.eyJmb3Jt\n  YXQiOjF9.AbCdEf`), CODE, "a wrapped copy still works");
  for (const bad of ["", "hello", "basalt-setup.1.", "basalt-setup.2.abc.def", `basalt-setup.1.${"a".repeat(1600)}.AbCdEf`, "x".repeat(20001)]) {
    assert.equal(readCode(bad), null, bad.slice(0, 40));
  }
});

test("a refusal is read from its detail's debug form, with what to do next", () => {
  const r = refusalFrom(400, refusalBody("failed_precondition", "LOGIN_FAILED", "The database refused the login."));
  assert.equal(r.reason, "LOGIN_FAILED");
  assert.equal(r.message, "The database refused the login.");
  assert.equal(refusalText(r), "The database refused the login.\nTry again later, or ask your bot for a new link.");
  const limited = refusalFrom(429, refusalBody("resource_exhausted", "RATE_LIMITED", "Too many requests.", 60));
  assert.equal(refusalText(limited), "Too many requests.\nTry again in 60 seconds.");
  const busy = refusalFrom(429, refusalBody("resource_exhausted", "BUSY", "Busy.", 5));
  assert.doesNotMatch(refusalText(busy), /basalt init/);
  assert.equal(refusalFrom(502, "<html>bad gateway</html>").message, "The connect service answered with an error (HTTP 502).");
  assert.equal(refusalFrom(400, JSON.stringify({ code: "invalid_argument", message: "raw" })).message, "The connect service answered with an error (invalid_argument).");
  assert.equal(refusalFrom(400, JSON.stringify({ details: [{ type: "basalt.connect.v1.Refusal", debug: { reason: "<b>", message: "m" } }] })).reason, "UNKNOWN");
});


test("the expiry countdown is in whole minutes and expires at zero", () => {
  const at = Date.parse("2026-11-21T10:00:00Z");
  assert.deepEqual(expiryCountdown("2026-11-21T10:00:00Z", at - 7 * 60_000), { expired: false, text: "expires in 7 min" });
  assert.deepEqual(expiryCountdown("2026-11-21T10:00:00Z", at - 1), { expired: false, text: "expires in 1 min" });
  assert.deepEqual(expiryCountdown("2026-11-21T10:00:00Z", at), { expired: true, text: "" });
  assert.equal(expiryCountdown("soon", 0).expired, true);
});

test("an open-link refusal uses the service message and names the bot", () => {
  const r = refusalFrom(400, refusalBody("invalid_argument", "EXPIRED", "This link expired. Ask familite-bot for a new one."));
  assert.equal(openLinkMessage(r, "familite-bot"), "This link expired. Ask familite-bot for a new one.");
  assert.equal(openLinkMessage(refusalFrom(400, refusalBody("failed_precondition", "ALREADY_USED", "This link was already used. Ask familite-bot for a new one.")), "familite-bot"), "This link was already used. Ask familite-bot for a new one.");
  assert.equal(openLinkMessage(refusalFrom(400, refusalBody("failed_precondition", "REPLACED", "This link was replaced by a newer link. Ask familite-bot for a new one.")), "familite-bot"), "This link was replaced by a newer link. Ask familite-bot for a new one.");
  assert.equal(openLinkMessage(refusalFrom(400, refusalBody("failed_precondition", "LOGIN_FAILED", "The database refused the login."))), null);
});

test("a call is one JSON POST to the service, without cookies, referrer, cache or redirects", async () => {
  const { calls, fetchFn } = service({ DescribeSetup: () => ({ body: { ok: true } }) });
  assert.deepEqual(await call(fetchFn, "DescribeSetup", { code: CODE }), { ok: true });
  const c = calls[0];
  assert.equal(c.url, "https://connect.basaltvault.app/basalt.connect.v1.SetupService/DescribeSetup");
  assert.equal(c.init.method, "POST");
  assert.deepEqual(Object.keys(c.init.headers), ["Content-Type"], "only the header the contract names");
  assert.equal(c.init.credentials, "omit");
  assert.equal(c.init.cache, "no-store");
  assert.equal(c.init.redirect, "error");
  assert.equal(c.init.referrerPolicy, "no-referrer");
  assert.deepEqual(c.body, { code: CODE });
});

test("a network failure says only that the service could not be reached", async () => {
  const fetchFn = async (_url, init) => {
    throw new TypeError(`Failed to fetch ${init.body}`);
  };
  await assert.rejects(call(fetchFn, "CheckSetup", { databaseUrl: MARKER }), (err) => {
    assert.equal(err.reason, "UNREACHABLE");
    assert.doesNotMatch(err.message, /Marker/);
    return true;
  });
});

test("check codes: the page's own passkey with the same code, and nothing else", () => {
  const mine = { credentialId: CRED_ID, checkCode: BASE_POINT_CODE };
  assert.equal(compareCheckCodes(mine, [{ credentialId: CRED_ID, label: "", checkCode: BASE_POINT_CODE }]), "");
  assert.match(compareCheckCodes(mine, [{ credentialId: CRED_ID, checkCode: "0000 0000 0000 0000 0000" }]), /different check code/);
  const wrong = compareCheckCodes(mine, [{ credentialId: CRED_ID, checkCode: "0000 0000 0000 0000 0000" }]);
  assert.match(wrong, /the engine lists each passkey of the database with its check code/, "a wrong code points to the engine's passkey list");
  assert.ok(wrong.includes(BASE_POINT_CODE), "it names the code this page computed");
  assert.doesNotMatch(wrong, /basalt passkey/);
  for (const msg of [
    compareCheckCodes(mine, [{ credentialId: CRED_ID, checkCode: BASE_POINT_CODE }, { credentialId: "other", checkCode: "x" }]),
    compareCheckCodes(mine, []),
    compareCheckCodes(null, [{ credentialId: "other" }]),
  ]) {
    assert.match(msg, /ask it for BasaltDB's status: the engine lists each passkey of the database with its check code/, msg);
    assert.doesNotMatch(msg, /basalt passkey/, msg);
  }
  assert.match(compareCheckCodes(mine, [{ credentialId: CRED_ID, checkCode: BASE_POINT_CODE }, { credentialId: "other", checkCode: "x" }]), /did not create/);
  assert.match(compareCheckCodes(mine, []), /does not report the passkey/);
  assert.equal(compareCheckCodes(null, []), "");
  assert.match(compareCheckCodes(null, [{ credentialId: "other" }]), /did not create/);
});

test("a database is named by its tenant or its host", () => {
  assert.deepEqual(databaseView(SUPABASE), { big: "abcdwxyzqrstuvwxyz01", sub: "Supabase project · database postgres", line: "Supabase project abcdwxyzqrstuvwxyz01, database postgres" });
  assert.equal(databaseView({ host: "db.abcdwxyzqrstuvwxyz01.supabase.co", port: 5432, database: "postgres", tenant: "abcdwxyzqrstuvwxyz01" }).big, "abcdwxyzqrstuvwxyz01");
  // A Supabase-looking tenant on another host, or on another project's own
  // host, is shown next to the host, never as the project.
  assert.deepEqual(databaseView({ host: "evil.example.com", port: 5432, database: "postgres", tenant: "abcdwxyzqrstuvwxyz01" }),
    { big: "evil.example.com", sub: "Port 5432 · tenant abcdwxyzqrstuvwxyz01 · database postgres", line: "evil.example.com:5432 (tenant abcdwxyzqrstuvwxyz01), database postgres" });
  assert.equal(databaseView({ host: "db.zzzzzzzzzzzzzzzzzzzz.supabase.co", port: 5432, database: "postgres", tenant: "abcdwxyzqrstuvwxyz01" }).big, "db.zzzzzzzzzzzzzzzzzzzz.supabase.co");
  assert.equal(databaseView({ host: "evilpooler.supabase.com", port: 6543, database: "postgres", tenant: "abcdwxyzqrstuvwxyz01" }).big, "evilpooler.supabase.com");
  assert.deepEqual(databaseView({ host: "eu.pool.example.net", port: 5432, database: "app", tenant: "shop-1" }),
    { big: "eu.pool.example.net", sub: "Port 5432 · tenant shop-1 · database app", line: "eu.pool.example.net:5432 (tenant shop-1), database app" });
  assert.deepEqual(databaseView({ host: "db.example.com", port: 6543, database: "app" }), { big: "db.example.com", sub: "Port 6543 · database app", line: "db.example.com:6543, database app" });
  assert.equal(databaseView(null), null);
});

test("tables get ticks only when CheckSetup says ticked and the setup has not run", () => {
  const all = tableRows(connectOnly(), connectOnlyCheck());
  assert.equal(all.ticks, true);
  assert.deepEqual(all.rows, [{ name: "public.logs", access: "noKey" }, { name: "public.payments", access: "write" }, { name: "public.users", access: "write" }]);
  assert.equal(tableRows(connectOnly("AGENT"), connectOnlyCheck({ ticked: false })).ticks, false, "a recovery code keeps its tables");
  assert.equal(tableRows(connectOnly(), connectOnlyCheck({ ticked: false })).ticks, false, "never ticks the service did not ask for");
  assert.equal(tableRows(connectOnly(), connectOnlyCheck({ alreadyRan: true })).ticks, false);
  assert.equal(tableRows(connectOnly(), connectOnlyCheck({ nothingToDo: true })).ticks, false);
  const listed = tableRows(summary("INSTALL"), {});
  assert.equal(listed.ticks, false);
  assert.deepEqual(listed.rows, [{ name: "public.leads", access: "write" }, { name: "public.notes", access: "read" }]);
});

test("without ticked (an older service), an allTables INSTALL still gets ticks; with it, ticked decides", () => {
  const absent = connectOnlyCheck();
  delete absent.ticked;
  assert.equal(tableRows(connectOnly(), absent).ticks, true, "field absent: the old rule");
  assert.equal(tableRows(connectOnly("AGENT"), absent).ticks, false, "field absent: no ticks for an AGENT code");
  assert.equal(tableRows(keepGrants(), absent).ticks, false, "field absent: no ticks for a keep-grants code");
  assert.equal(tableRows(connectOnly(), connectOnlyCheck({ ticked: false })).ticks, false, "ticked false: none");
  assert.equal(tableRows(connectOnly(), connectOnlyCheck({ ticked: true })).ticks, true, "ticked true: ticks");
  assert.equal(tableRows(keepGrants(), connectOnlyCheck({ ticked: true })).ticks, true);
});

test("a connect-only INSTALL against a service with no ticked field still shows ticks and sends the ticked tables", async () => {
  const nodes = fakeDocument();
  const body = connectOnlyCheck({ ticket: "", columns: [] });
  delete body.ticked;
  const { calls, fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => ({ body }),
  });
  await toPaste(nodes, env(fetchFn));
  await paste(nodes);
  await nodes["go-on"].click();
  assert.equal(shown(nodes), "s-tables");
  assert.equal([...nodes.tables.walk()].filter((n) => n.tagName === "INPUT").length, 3);
  assert.equal(calls.filter((c) => c.method === "RunSetup").length, 0);
});

test("a keep-grants AGENT code: ticks over the listing for a dropped or empty role, no tables for a kept one", () => {
  const dropped = tableRows(keepGrants(), connectOnlyCheck());
  assert.equal(dropped.ticks, true);
  assert.deepEqual(dropped.rows.map((r) => r.name), ["public.logs", "public.payments", "public.users"]);
  const kept = tableRows(keepGrants(), { notes: [], tables: [] });
  assert.equal(kept.ticks, false);
  assert.deepEqual(kept.rows, []);
});

test("row-level security questions are answered all rows for the included tables only", () => {
  const qs = connectOnlyCheck().questions;
  assert.deepEqual(answersFor(qs, ["public.users"]), [{ kind: "ROW_LEVEL_SECURITY", table: "public.users", choice: "ALL_ROWS" }]);
  assert.equal(answersFor(qs, null).length, 2);
});

test("labels: only the changes, each with the class it had, and the rest as PUBLIC or restPublic", () => {
  const l = new Labels(connectOnlyCheck().columns);
  const both = ["public.users", "public.payments"];
  assert.deepEqual(l.request(both, "changes"), {}, "no change, no entry");
  l.set("public.users", "email", { class: "IDENTIFIER", entityType: "EMAIL" });
  l.set("public.users", "password_hash", { class: "SECRET" }); // as it was: no entry
  l.set("public.users", "created_at", { class: "IDENTIFIER", entityType: "OTHER" });
  l.set("public.payments", "card_last4", { class: "SECRET" });
  assert.deepEqual(l.request(["public.users"], "changes").columnClasses, [
    { table: "public.users", column: "email", class: "IDENTIFIER", entityType: "EMAIL", was: { class: "UNCLASSIFIED" } },
    { table: "public.users", column: "created_at", class: "IDENTIFIER", entityType: "OTHER", was: { class: "PUBLIC" } },
  ], "an unticked table's labels are dropped");
  assert.deepEqual(l.request(both, "skip"), {});
  assert.deepEqual(l.unlabeled(both).map((c) => c.column), ["phone"]);
  const rest = l.request(both, "rest");
  assert.equal(rest.restPublic, undefined);
  assert.deepEqual(rest.columnClasses.at(-1), { table: "public.users", column: "phone", class: "PUBLIC", was: { class: "UNCLASSIFIED" } });
  l.set("public.users", "phone", { class: "IDENTIFIER", entityType: "PHONE", phoneRegion: "" });
  assert.match(l.problem(both), /country of the phone numbers in users\.phone/);
  l.set("public.users", "phone", { class: "IDENTIFIER", entityType: "PHONE", phoneRegion: "DE" });
  assert.equal(l.problem(both), "");
  assert.deepEqual(l.request(both, "changes").columnClasses.find((e) => e.column === "phone"), { table: "public.users", column: "phone", class: "IDENTIFIER", entityType: "PHONE", phoneRegion: "DE", was: { class: "UNCLASSIFIED" } });

  const many = new Labels(Array.from({ length: MAX_LABELS + 1 }, (_, i) => ({ table: "public.t", column: `c${i}` })));
  many.set("public.t", "c0", { class: "SECRET" });
  const over = many.request(["public.t"], "rest");
  assert.equal(over.restPublic, true, "over 500 entries, the rest goes as one flag");
  assert.deepEqual(over.columnClasses, [{ table: "public.t", column: "c0", class: "SECRET", was: { class: "UNCLASSIFIED" } }]);
  assert.deepEqual(restNote({ count: 500, forced: true }), ["All 500 unlabeled columns will be marked not personal."]);
  assert.deepEqual(restNote({ count: 1 }), ["1 column will be marked not personal."]);
});

test("the flow refuses a step out of order", async () => {
  const flow = new Flow({ fetch: async () => assert.fail("no call out of order"), credentials: credentials() });
  await assert.rejects(flow.checkSetup(MARKER), /not at the paste step/);
  await assert.rejects(flow.runSetup([]), /not at the approve step/);
  await assert.rejects(flow.createPasskey(), /not at the passkey step/);
  assert.throws(() => flow.confirmBot(), /not at the code check/);
  assert.equal(flow.holdsConnectionString, false);
});

test("the page names no connection as made and links the waitlist and the Cloud SQL docs plainly", () => {
  const text = HTML.replace(/<[^>]+>/g, " ");
  assert.doesNotMatch(text, /\bconnected\b/i);
  assert.match(HTML, new RegExp(`<a href="${WAITLIST.replace(/[.#/]/g, "\\$&")}" target="_blank" rel="noopener noreferrer">Join the list</a>`));
  assert.match(HTML, /<a href="https:\/\/cloud\.google\.com\/sql\/docs\/postgres\/manage-ssl-instance" target="_blank" rel="noopener noreferrer">How to find it<\/a>/);
  assert.equal((HTML.match(/<a /g) ?? []).length, 2, "two plain links: the waitlist, and where Cloud SQL shows its certificate authority");
  assert.doesNotMatch(HTML, /<form|<iframe|style="/);
  assert.match(HTML, /<input id="database-url" class="text" type="password" autocomplete="off"/);
});

// ---- The page ----

test("the page runs only at the portal", async () => {
  const nodes = fakeDocument();
  const out = start({ location: { origin: "https://portal.basaltvault.app.evil.example", hash: `#${CODE}` }, fetch: async () => assert.fail("no call"), credentials: credentials() });
  assert.equal(out, null);
  assert.equal(nodes.error.hidden, false);
  assert.match(nodes["error-text"].textContent, /only runs at https:\/\/portal\.basaltvault\.app/);
  assert.equal(nodes.main.hidden, true);
});

test("a connect-only INSTALL: the code, the passkey, the reach check, ticks, labels, approval and the pick-up", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const ch = challenge();
  let polls = 0;
  let watches = 0;
  const { calls, fetchFn, methods } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: ch } }),
    CheckSetup: () => ({ body: connectOnlyCheck() }),
    HandoffStatus: (req) => {
      if (req.ticket.startsWith("preview")) {
        polls++;
        return { body: { state: "HELD", phase: "PREVIEW", ticket: `${PREVIEW_TICKET}${polls}`, reach: polls < 2 ? undefined : { result: "REACHABLE", reportedAt: "2026-11-20T10:00:15Z" } } };
      }
      watches++;
      return { body: watches < 3 ? { state: "HELD", phase: "SET_UP", ticket: `${SETUP_TICKET}${watches}` } : { state: "COLLECTED", phase: "SET_UP", collectedAt: "2026-11-20T10:01:00Z", ticket: `${SETUP_TICKET}${watches}` } };
    },
    RunSetup: () => ({ body: { passkeys: [{ credentialId: CRED_ID, label: "", checkCode: BASE_POINT_CODE }], ticket: SETUP_TICKET } }),
  });
  const creds = credentials();
  const e = env(fetchFn, creds);
  const { flow, ready } = start(e);
  await ready;

  // 1: the bot, the full code, two buttons; nothing to paste yet.
  assert.deepEqual(methods(), ["DescribeSetup"]);
  assert.equal(shown(nodes), "s-bot");
  assert.equal(nodes["addr-warn"].hidden, false);
  assert.equal(nodes.host.textContent, "portal.basaltvault.app");
  assert.equal(nodes["bot-name"].textContent, "familite-bot");
  assert.equal(nodes.avatar.textContent, "F");
  assert.equal(nodes["bot-wants"].textContent, "wants access to your database");
  assert.equal(nodes.fingerprint.textContent, "3f9a 21c0 7d44 e1b2 90ac");
  assert.match(nodes.facts.textContent, /Database: the one you paste below/);
  assert.equal(nodes.back.hidden, true);
  await nodes["same-code"].click();

  // 2: create the passkey.
  assert.equal(shown(nodes), "s-passkey");
  assert.equal(nodes["passkey-title"].textContent, "Create your approval passkey");
  assert.equal(nodes["passkey-existing"].hidden, false, "Already have one? Use it");
  await nodes["passkey-go"].click();
  const pk = creds.log[0].opts.publicKey;
  assert.equal(creds.log[0].op, "create");
  assert.deepEqual(pk.challenge, b64urlDecode(ch.challenge));
  assert.deepEqual(pk.user.id, b64urlDecode(ch.userId));
  assert.equal(pk.rp.id, "basaltvault.app");

  // 3: the string, hidden by default; the toggle shows it and a new paste
  // hides it again. Something that is not Postgres is refused here.
  assert.equal(shown(nodes), "s-paste");
  assert.match(nodes.disclosure.textContent, /while your bot tests that its server can reach it, without signing in/);
  assert.equal(nodes["database-url"].type, "password");
  await nodes.reveal.click();
  assert.equal(nodes["database-url"].type, "text");
  assert.equal(nodes.reveal.getAttribute("aria-pressed"), "true");
  assert.equal(nodes.reveal.getAttribute("aria-label"), "Hide connection string");
  nodes["database-url"].fire("paste");
  assert.equal(nodes["database-url"].type, "password");
  assert.equal(nodes.reveal.getAttribute("aria-label"), "Show connection string");
  await paste(nodes, "mysql://root:pw@db.example.com/app");
  assert.deepEqual(methods(), ["DescribeSetup"], "refused on the page, before any call");
  assert.equal(nodes["paste-error"].textContent, NOT_A_URL, "a pasted string that is no connection URL says so and sends nothing");
  await nodes.reveal.click();
  await paste(nodes);
  assert.equal(nodes["database-url"].value, "", "the box is emptied as soon as it is read");
  assert.equal(nodes["database-url"].type, "password");

  // 3b: CheckSetup, then HandoffStatus with the newest ticket until the
  // engine's report, then screen 4.
  assert.deepEqual(methods(), ["DescribeSetup", "CheckSetup", "HandoffStatus", "HandoffStatus"]);
  assert.deepEqual(calls[1].body, { code: CODE, databaseUrl: MARKER });
  assert.deepEqual(calls[2].body, { ticket: PREVIEW_TICKET });
  assert.deepEqual(calls[3].body, { ticket: `${PREVIEW_TICKET}1` }, "the newest ticket");
  assert.equal(nodes["chk-login"].textContent, "Signed in to the database");
  assert.equal(nodes["chk-tables"].textContent, "Found 3 tables");
  assert.equal(nodes["chk-reach"].textContent, "familite-bot can reach it");

  // 4: the database large, its tables ticked, one read only, one not
  // offered. Unticking one changes the count; none at all is refused.
  assert.equal(shown(nodes), "s-tables");
  assert.equal(nodes["db-name"].textContent, "abcdwxyzqrstuvwxyz01");
  assert.equal(nodes["db-sub"].textContent, "Supabase project · database postgres");
  assert.equal(nodes["db-label"].textContent, "This is the database familite-bot will use");
  assert.equal(nodes["db-reach"].hidden, false);
  assert.equal(nodes["tables-count"].textContent, "3 of 3");
  assert.match(nodes.tables.textContent, /logsread only \(no row ID\)/);
  assert.equal(nodes.excluded.textContent, "Not offered: audit (owned by another role)");
  assert.match(nodes["tables-note"].textContent, /every row of the ticked tables, and can't see the unticked ones/);
  const boxes = [...nodes.tables.walk()].filter((n) => n.tagName === "INPUT");
  assert.equal(boxes.length, 3);
  for (const b of boxes) {
    b.checked = false;
    b.fire("change");
  }
  assert.equal(nodes["tables-next"].disabled, true);
  assert.match(nodes["tables-error"].textContent, /Tick at least one table/);
  for (const b of boxes.filter((x) => x.value !== "public.payments")) {
    b.checked = true;
    b.fire("change");
  }
  assert.equal(nodes["tables-count"].textContent, "2 of 3");
  await nodes["tables-next"].click();

  // 5: the labels of the ticked tables, the first folded open. A classed
  // column offers no blank; PUBLIC and FREE_TEXT show fixed with change.
  assert.equal(shown(nodes), "s-labels");
  const tables = nodes["label-tables"].children;
  assert.deepEqual(tables.map((d) => d.children[0].textContent), ["users 4 columns", "logs 2 columns"], "in CheckSetup's order");
  assert.deepEqual(tables.map((d) => d.open), [true, false]);
  const select = (name) => find(nodes["label-tables"], (n) => n.tagName === "SELECT" && n.getAttribute("aria-label") === `Label for ${name}`);
  const hasBlank = (s) => s.children.some((o) => o.tagName === "OPTION" && o.value === "" && !o.disabled);
  assert.equal(hasBlank(select("users.email")), true);
  assert.equal(hasBlank(select("users.password_hash")), false, "never erases a class");
  assert.equal(select("users.password_hash").value, "SECRET");
  assert.equal(select("users.created_at").hidden, true);
  assert.match(nodes["label-tables"].textContent, /Not personal/);
  assert.match(nodes["unlabeled-warn"].textContent, /They'll be blocked once PII protection ships, until you label them\./);
  select("users.email").value = "IDENTIFIER:EMAIL";
  select("users.email").fire("change");
  select("users.phone").value = "IDENTIFIER:PHONE";
  select("users.phone").fire("change");
  // The choice for the columns left unlabeled: leave them, by default.
  assert.equal(nodes["rest-choice"].hidden, false);
  assert.equal(nodes["rest-leave"].checked, true);
  assert.equal(nodes["rest-mark"].checked, false);
  nodes["rest-mark"].checked = true;
  nodes["rest-mark"].fire("change");
  await nodes["labels-next"].click();
  assert.match(nodes["labels-error"].textContent, /country of the phone numbers in users\.phone/);
  const region = find(nodes["label-tables"], (n) => n.tagName === "INPUT" && /users\.phone/.test(n.getAttribute("aria-label") ?? ""));
  assert.equal(region.hidden, false);
  region.value = "de";
  region.fire("input");
  // Mark them as not personal: the note under it counts what it marks
  // (logs.at, in a folded table); Continue goes straight to the approval.
  assert.equal(nodes["rest-note"].hidden, false);
  assert.equal(nodes["rest-note"].textContent, "1 column will be marked not personal.");
  await nodes["labels-next"].click();

  // 6: approve.
  assert.equal(shown(nodes), "s-approve");
  assert.equal(nodes["ap-db"].textContent, "abcdwxyzqrstuvwxyz01");
  assert.equal(nodes["ap-counts"].textContent, "2 tables · 2 columns marked · the rest not personal");
  assert.equal(nodes["ap-limits"].hidden, false);
  assert.match(HTML, /<button id="approve" type="button">Approve with passkey<\/button>/);
  assert.equal(flow.holdsConnectionString, true);
  await nodes.approve.click();
  const run = calls.find((c) => c.method === "RunSetup").body;
  assert.equal(run.code, CODE);
  assert.equal(run.databaseUrl, MARKER);
  assert.deepEqual(run.includedTables, ["public.logs", "public.users"]);
  assert.deepEqual(run.answers, [{ kind: "ROW_LEVEL_SECURITY", table: "public.users", choice: "ALL_ROWS" }], "no answer for the unticked table");
  assert.deepEqual(run.columnClasses, [
    { table: "public.users", column: "email", class: "IDENTIFIER", entityType: "EMAIL", was: { class: "UNCLASSIFIED" } },
    { table: "public.users", column: "phone", class: "IDENTIFIER", entityType: "PHONE", phoneRegion: "DE", was: { class: "UNCLASSIFIED" } },
    { table: "public.logs", column: "at", class: "PUBLIC", was: { class: "UNCLASSIFIED" } },
  ]);
  assert.equal(run.restPublic, undefined);
  assert.deepEqual(run.challenge, ch, "the challenge goes back unchanged");
  assert.equal(run.passkey.credentialId, CRED_ID);
  assert.equal(run.passkey.publicKey, b64urlEncode(SPKI));
  assert.equal(flow.holdsConnectionString, false, "cleared after RunSetup");

  // 7: set up, the pick-up watched with the set-up ticket, the check code.
  assert.equal(shown(nodes), "s-done");
  assert.equal(nodes["addr-warn"].hidden, true);
  assert.equal(nodes["done-title"].textContent, "✓ Set up: one step left in the chat");
  const watched = calls.filter((c) => c.method === "HandoffStatus").slice(2).map((c) => c.body.ticket);
  assert.deepEqual(watched, [SETUP_TICKET, `${SETUP_TICKET}1`, `${SETUP_TICKET}2`]);
  assert.equal(nodes["done-pickup"].className, "check ok");
  assert.equal(nodes["pickup-text"].textContent, "Your bot picked up the address of Supabase project abcdwxyzqrstuvwxyz01, database postgres. It will ask you in the chat to confirm this database.");
  assert.equal(nodes["chat-text"].textContent, "familite-bot will ask you to confirm the database and show this passkey code:");
  assert.equal(nodes["check-code"].textContent, BASE_POINT_CODE);
  assert.equal(nodes["check-code"].hidden, false);
  assert.equal(nodes["check-problem"].hidden, true);
  assert.equal(nodes.waitlist.hidden, false);

  // The connection string is in two request bodies and nowhere else; the
  // tickets never reach the page.
  assert.deepEqual(calls.filter((c) => c.raw.includes("Marker-7f3a9c")).map((c) => c.method), ["CheckSetup", "RunSetup"]);
  for (const c of calls) assert.ok(!c.url.includes("Marker"));
  const all = everything(nodes);
  assert.doesNotMatch(all, /Marker-7f3a9c/);
  assert.doesNotMatch(all, /ticket/i);
  assert.doesNotMatch(all, /\bconnected\b/i);
  assert.equal(e.location.hash, `#${CODE}`, "the address is not changed");
});

test("a bot that can't reach the database: the reason's advice, and another string from scratch", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn, methods } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => ({ body: connectOnlyCheck() }),
    HandoffStatus: () => ({ body: { state: "COLLECTED", phase: "PREVIEW", reach: { result: "UNREACHABLE", reason: "TLS_NOT_VERIFIED" } } }),
  });
  const { flow } = await toPaste(nodes, env(fetchFn));
  await paste(nodes);
  assert.equal(shown(nodes), "s-unreach");
  assert.equal(nodes["unreach-title"].textContent, "familite-bot can't reach this database");
  assert.match(nodes["unreach-text"].textContent, /certificate could not be verified from familite-bot's server/);
  assert.doesNotMatch(nodes["unreach-text"].textContent, /pooler/i, "the pooler string is no certificate fix");
  await nodes["paste-again"].click();
  assert.equal(shown(nodes), "s-paste");
  assert.equal(flow.holdsConnectionString, false);
  assert.equal(flow.holdsTicket, false);
  assert.equal(nodes["paste-error"].hidden, true);
  assert.equal(calls.length, 3);
  assert.deepEqual(methods(), ["DescribeSetup", "CheckSetup", "HandoffStatus"]);
});

test("no report within a minute: OfferAddress once, then retry or go on anyway", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn, methods } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => ({ body: connectOnlyCheck() }),
    HandoffStatus: () => ({ body: { state: "UNKNOWN" } }),
    OfferAddress: () => ({ body: { state: "HELD" } }),
  });
  const e = env(fetchFn);
  await toPaste(nodes, e);
  await paste(nodes);
  assert.equal(shown(nodes), "s-checking");
  assert.equal(nodes.nocheck.hidden, false);
  assert.equal(nodes["nocheck-text"].textContent, 'Couldn\'t check whether familite-bot can reach it. Tell familite-bot "check your status" in the chat, then retry.');
  assert.equal(methods().filter((m) => m === "OfferAddress").length, 1, "once per check");
  assert.equal(e.clock.t, 60000, "a minute");
  await nodes["retry-reach"].click();
  assert.equal(methods().filter((m) => m === "OfferAddress").length, 2, "once more for the retry");
  assert.equal(methods().filter((m) => m === "CheckSetup").length, 1, "the ticket is still there");
  await nodes["go-on"].click();
  assert.equal(shown(nodes), "s-tables");
  assert.equal(nodes["db-reach"].hidden, true);
  for (const c of calls.filter((x) => x.method !== "CheckSetup")) assert.doesNotMatch(c.raw, /Marker/);
});

test("no preview ticket (the service's caps): couldn't check at once, and Retry asks CheckSetup again", async () => {
  const nodes = fakeDocument();
  let checks = 0;
  const { fetchFn, methods } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => ({ body: connectOnlyCheck({ ticket: ++checks === 1 ? "" : PREVIEW_TICKET }) }),
    HandoffStatus: () => ({ body: { state: "HELD", phase: "PREVIEW", reach: { result: "REACHABLE" } } }),
  });
  const { flow } = await toPaste(nodes, env(fetchFn));
  await paste(nodes);
  assert.equal(nodes.nocheck.hidden, false);
  assert.deepEqual(methods(), ["DescribeSetup", "CheckSetup"]);
  await nodes["retry-reach"].click();
  assert.deepEqual(methods(), ["DescribeSetup", "CheckSetup", "CheckSetup", "HandoffStatus"]);
  assert.equal(shown(nodes), "s-tables");
  assert.equal(flow.holdsConnectionString, true);
});

test("a refused string: the message with what to do next, the string dropped and the box hidden again", async () => {
  const nodes = fakeDocument();
  let checks = 0;
  const { fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => (++checks === 1
      ? { status: 400, body: refusalBody("failed_precondition", "LOGIN_FAILED", "The database refused the login.") }
      : { body: connectOnlyCheck({ ticket: "" }) }),
  });
  const { flow } = await toPaste(nodes, env(fetchFn));
  await nodes.reveal.click();
  await paste(nodes);
  assert.equal(shown(nodes), "s-paste");
  assert.equal(nodes["paste-error"].textContent, "The database refused the login.\nTry again later, or ask your bot for a new link.");
  assert.equal(nodes["database-url"].type, "password", "hidden again after a refusal");
  assert.equal(flow.holdsConnectionString, false);
  assert.doesNotMatch(everything(nodes), /Marker-7f3a9c/);
});

test("a code with a target: no reach check, the code's tables without ticks, and 'done' in the chat", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const { calls, fetchFn, methods } = service({
    DescribeSetup: () => ({ body: { summary: summary("INSTALL"), challenge: challenge() } }),
    CheckSetup: () => ({
      body: {
        questions: [{ kind: "ROW_LEVEL_SECURITY", table: "public.leads", text: "q", choices: ["ALL_ROWS", "NONE"] }],
        passkeyNeeded: true,
        notes: ["Statement timeout now in force: 5000 ms."],
        database: { host: "db.example.com", port: 5432, database: "app" },
      },
    }),
    RunSetup: () => ({ body: { warnings: ["row-level security still hides public.notes"], passkeys: [{ credentialId: CRED_ID, checkCode: BASE_POINT_CODE }] } }),
  });
  await toPaste(nodes, env(fetchFn));
  assert.match(nodes.disclosure.textContent, /^Your database password goes to BasaltVault's connect service for this one setup and is never stored\.$/);
  await paste(nodes);
  assert.equal(shown(nodes), "s-tables");
  assert.equal(nodes["db-name"].textContent, "db.example.com");
  assert.equal(nodes["db-sub"].textContent, "Port 5432 · database app");
  assert.equal([...nodes.tables.walk()].filter((n) => n.tagName === "INPUT").length, 0, "no ticks");
  assert.match(nodes.tables.textContent, /leads/);
  assert.match(nodes.tables.textContent, /notesread only/);
  assert.match(nodes.notes.textContent, /Statement timeout/);
  await nodes["tables-next"].click();
  assert.equal(shown(nodes), "s-approve", "no columns, no labels step");
  await nodes.approve.click();
  const run = calls.at(-1).body;
  assert.equal(run.includedTables, undefined);
  assert.equal(run.columnClasses, undefined);
  assert.deepEqual(run.answers, [{ kind: "ROW_LEVEL_SECURITY", table: "public.leads", choice: "ALL_ROWS" }]);
  assert.equal(shown(nodes), "s-done");
  assert.ok(!methods().includes("HandoffStatus"));
  assert.equal(nodes["done-pickup"].hidden, true);
  assert.equal(nodes["chat-text"].textContent, 'Tell familite-bot "done" so it checks now. It names this passkey code when it picks up the setup:');
  assert.match(nodes.warnings.textContent, /still hides/);
});

test("a later code signs with the existing passkey; approve makes one first when the database has none", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: summary("AGENT"), challenge: challenge() } }),
    CheckSetup: () => ({ body: { passkeyNeeded: true } }),
    RunSetup: () => ({ body: { passkeys: [{ credentialId: CRED_ID, checkCode: BASE_POINT_CODE }] } }),
  });
  const creds = credentials();
  const { ready } = start(env(fetchFn, creds));
  await ready;
  assert.equal(nodes["bot-wants"].textContent, "wants to change its access to your database");
  await nodes["same-code"].click();
  assert.equal(nodes["passkey-go"].textContent, "Sign with your passkey");
  assert.equal(nodes["passkey-existing"].hidden, true);
  await nodes["passkey-go"].click();
  assert.equal(creds.log[0].op, "get");
  assert.equal(creds.log[0].opts.publicKey.rpId, "basaltvault.app");
  await paste(nodes);
  assert.equal(shown(nodes), "s-doctor");
  await nodes["doc-go"].click();
  assert.equal(shown(nodes), "s-approve");
  await nodes.approve.click();
  assert.equal(creds.log[1].op, "create", "the database has no passkey: one is made at approval");
  assert.equal(calls.at(-1).method, "RunSetup");
  assert.equal(calls.at(-1).body.passkey.credentialId, CRED_ID);
  assert.equal(nodes["check-code"].textContent, BASE_POINT_CODE);
});

test("an INSTALL may use the passkey the database has, and cannot skip one", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: summary("INSTALL"), challenge: challenge() } }),
    CheckSetup: () => ({ body: { passkeyNeeded: false } }),
    RunSetup: () => ({ body: {} }),
  });
  const creds = credentials();
  creds.create = async () => {
    throw Object.assign(new Error("cancelled"), { name: "NotAllowedError" });
  };
  const { flow, ready } = start(env(fetchFn, creds));
  await ready;
  await nodes["same-code"].click();
  await nodes["passkey-go"].click();
  assert.equal(shown(nodes), "s-passkey");
  assert.equal(nodes["passkey-skip"].hidden, true);
  assert.throws(() => flow.skipSign(), /not at the passkey step/);
  await nodes["passkey-use"].click();
  assert.equal(creds.log[0].op, "get");
  assert.equal(shown(nodes), "s-paste");
  await paste(nodes);
  await nodes["tables-next"].click();
  await nodes.approve.click();
  assert.equal(calls.at(-1).body.passkey, undefined, "nothing of the signature is sent");
  assert.equal(nodes["check-code"].hidden, true);
  assert.equal(nodes["check-problem"].hidden, true);
});

test("an upgrade without a passkey on this device goes on after a warning; nothing to do", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: { ...summary("UPGRADE"), write: [], read: [] }, challenge: challenge() } }),
    CheckSetup: () => ({ body: { notes: ["nothing to upgrade"], nothingToDo: true } }),
    RunSetup: () => ({ body: { nothingToDo: true } }),
  });
  const creds = credentials();
  creds.get = async () => {
    throw Object.assign(new Error("cancelled"), { name: "NotAllowedError" });
  };
  const { ready } = start(env(fetchFn, creds));
  await ready;
  assert.equal(nodes["bot-name"].textContent, "Your bot");
  await nodes["same-code"].click();
  await nodes["passkey-go"].click();
  assert.equal(shown(nodes), "s-passkey", "a failed sign does not open the paste box");
  assert.equal(nodes["passkey-skip"].hidden, false);
  nodes["passkey-skip"].click();
  assert.equal(shown(nodes), "s-paste");
  assert.match(nodes["paste-error"].textContent, /may not be the real site/);
  await paste(nodes);
  assert.equal(shown(nodes), "s-doctor", "a code with a target gets the Update check");
  await nodes["doc-go"].click();
  assert.equal(nodes["ap-limits"].hidden, true);
  await nodes.approve.click();
  assert.equal(calls.at(-1).body.passkey, undefined);
  assert.match(nodes["done-title"].textContent, /Nothing to do/);
});

test("a different code stops the page", async () => {
  const nodes = fakeDocument();
  const { fetchFn, methods } = service({ DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }) });
  const { flow, ready } = start(env(fetchFn));
  await ready;
  await nodes["different-code"].click();
  assert.equal(shown(nodes), "s-stop");
  assert.equal(nodes.back.hidden, true);
  assert.equal(flow.step, "stopped");
  assert.throws(() => flow.confirmBot());
  assert.deepEqual(methods(), ["DescribeSetup"]);
});

test("refusals of RunSetup send the person back to paste, with what changed", async () => {
  const nodes = fakeDocument();
  let runs = 0;
  const { flow } = await (async () => {
    const svc = service({
      DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
      CheckSetup: () => ({ body: connectOnlyCheck({ ticket: "", columns: [] }) }),
      RunSetup: () => (++runs === 1
        ? { status: 400, body: refusalBody("failed_precondition", "TABLES_CHANGED", "The tables changed since they were listed. Nothing changed.") }
        : { status: 400, body: refusalBody("failed_precondition", "SETUP_FAILED", "The admin role lacks a privilege. Nothing changed.") }),
    });
    return toPaste(nodes, env(svc.fetchFn));
  })();
  for (const want of [/Paste the connection string again to see the tables as they are now/, /lacks a privilege[\s\S]*Paste the connection string again to retry/]) {
    await paste(nodes);
    await nodes["go-on"].click();
    await nodes["tables-next"].click();
    await nodes.approve.click();
    assert.equal(shown(nodes), "s-paste");
    assert.match(nodes["paste-error"].textContent, want);
    assert.equal(flow.holdsConnectionString, false);
  }
  assert.doesNotMatch(everything(nodes), /Marker-7f3a9c/);
});

test("an expired challenge or a refused passkey sends the person back to the link", async () => {
  for (const reason of ["CHALLENGE_EXPIRED", "PASSKEY_INVALID"]) {
    const nodes = fakeDocument();
    const { calls, fetchFn } = service({
      DescribeSetup: () => ({ body: { summary: summary("INSTALL"), challenge: challenge() } }),
      CheckSetup: () => ({ body: {} }),
      RunSetup: () => ({ status: 400, body: refusalBody("invalid_argument", reason, "Refused.") }),
    });
    const { flow } = await toPaste(nodes, env(fetchFn));
    await paste(nodes);
    await nodes["tables-next"].click();
    await nodes.approve.click();
    assert.equal(nodes.error.hidden, false);
    assert.match(nodes["error-text"].textContent, /Open the link from your bot again/);
    assert.equal(nodes["s-paste"].hidden, true, "no retry with the same registration");
    assert.equal(calls.filter((c) => c.method === "RunSetup").length, 1);
    assert.equal(flow.holdsConnectionString, false);
  }
});

test("a RunSetup answer that never arrives shows the page's own check code and sends the person to the bot", async () => {
  const nodes = fakeDocument();
  const { fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: summary("INSTALL"), challenge: challenge() } }),
    CheckSetup: () => ({ body: {} }),
    RunSetup: () => {
      throw new TypeError("Failed to fetch");
    },
  });
  const { flow } = await toPaste(nodes, env(fetchFn));
  await paste(nodes);
  await nodes["tables-next"].click();
  await nodes.approve.click();
  assert.match(nodes["error-text"].textContent, /cannot tell whether the setup ran/);
  assert.equal(nodes["error-check-code"].textContent, BASE_POINT_CODE);
  assert.equal(nodes["error-code"].hidden, false);
  assert.equal(nodes["s-done"].hidden, true, "no result, no waitlist");
  assert.equal(flow.holdsConnectionString, false);
  assert.doesNotMatch(everything(nodes), /Marker-7f3a9c/);
});

test("a setup that already ran: no ticks, no labels, nothing of the choices sent, no check code", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => ({ body: { database: SUPABASE, alreadyRan: true } }),
    RunSetup: () => ({ body: { ticket: SETUP_TICKET, reconnected: true } }),
    HandoffStatus: () => ({ body: { state: "COLLECTED", phase: "SET_UP" } }),
  });
  await toPaste(nodes, env(fetchFn));
  await paste(nodes);
  assert.equal(shown(nodes), "s-tables", "no reach check on a re-run");
  assert.equal(nodes["already-ran"].hidden, false);
  assert.equal(nodes["tables-box"].hidden, true);
  await nodes["tables-next"].click();
  assert.equal(shown(nodes), "s-approve");
  assert.equal(nodes["ap-counts"].hidden, true);
  await nodes.approve.click();
  const run = calls.find((c) => c.method === "RunSetup").body;
  assert.deepEqual(Object.keys(run).sort(), ["answers", "code", "databaseUrl"]);
  assert.equal(nodes.reconnected.hidden, false);
  assert.equal(nodes["check-code"].hidden, true);
  assert.equal(nodes["check-problem"].hidden, true, "a re-run registers no passkey: nothing to compare");
  assert.equal(nodes["chat-text"].textContent, "familite-bot will ask you to confirm the database.");
});

test("a pick-up that takes over 2 minutes says to tell the bot", async () => {
  const nodes = fakeDocument();
  const { fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => ({ body: connectOnlyCheck({ ticket: "", columns: [] }) }),
    RunSetup: () => ({ body: { ticket: SETUP_TICKET } }),
    HandoffStatus: () => ({ body: { state: "HELD", phase: "SET_UP" } }),
  });
  const e = env(fetchFn);
  await toPaste(nodes, e);
  await paste(nodes);
  await nodes["go-on"].click();
  await nodes["tables-next"].click();
  await nodes.approve.click();
  assert.ok(e.clock.t >= LATE_MS);
  assert.equal(nodes["pickup-text"].textContent, "Your bot hasn't picked it up yet. Tell it to check its status.");
  assert.equal(nodes["done-pickup"].className, "check wait");
});

test("a keep-grants code for a dropped or empty role: ticks, at least one, and only the ticked tables are sent", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: keepGrants(), challenge: challenge() } }),
    CheckSetup: () => ({ body: connectOnlyCheck({ ticket: "", columns: [], passkeyNeeded: false }) }),
    RunSetup: () => ({ body: {} }),
  });
  await toPaste(nodes, env(fetchFn));
  await paste(nodes);
  if (shown(nodes) !== "s-tables") await nodes["go-on"].click();
  assert.equal(shown(nodes), "s-tables");
  const boxes = [...nodes.tables.walk()].filter((n) => n.tagName === "INPUT");
  assert.deepEqual(boxes.map((b) => b.value), ["public.logs", "public.payments", "public.users"]);
  for (const b of boxes) {
    b.checked = false;
    b.fire("change");
  }
  assert.equal(nodes["tables-next"].disabled, true, "never all of public unticked");
  assert.equal(nodes["tables-error"].textContent, "Tick at least one table.");
  assert.equal(nodes["tables-error"].hidden, false);
  boxes[2].checked = true;
  boxes[2].fire("change");
  assert.equal(nodes["tables-next"].disabled, false);
  await nodes["tables-next"].click();
  assert.equal(shown(nodes), "s-approve");
  await nodes.approve.click();
  const run = calls.filter((c) => c.method === "RunSetup").at(-1).body;
  assert.deepEqual(run.includedTables, ["public.users"]);
});

test("a keep-grants code for a kept role: no ticks and no includedTables", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: keepGrants(), challenge: challenge() } }),
    CheckSetup: () => ({ body: { passkeyNeeded: false, notes: [], database: SUPABASE } }),
    RunSetup: () => ({ body: {} }),
  });
  await toPaste(nodes, env(fetchFn));
  await paste(nodes);
  if (shown(nodes) !== "s-tables") await nodes["go-on"].click();
  assert.equal(shown(nodes), "s-tables");
  assert.equal([...nodes.tables.walk()].filter((n) => n.tagName === "INPUT").length, 0, "no ticks");
  assert.equal(nodes["tables-next"].disabled, false);
  await nodes["tables-next"].click();
  await nodes.approve.click();
  const run = calls.filter((c) => c.method === "RunSetup").at(-1).body;
  assert.equal(run.includedTables, undefined);
});

test("Back keeps the person's ticks and labels, and back to the paste step drops the string", async () => {
  const nodes = fakeDocument();
  const { fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => ({ body: connectOnlyCheck({ ticket: "" }) }),
  });
  const { flow } = await toPaste(nodes, env(fetchFn));
  await paste(nodes);
  await nodes["go-on"].click();
  const pay = [...nodes.tables.walk()].find((n) => n.tagName === "INPUT" && n.value === "public.payments");
  pay.checked = false;
  pay.fire("change");
  await nodes["tables-next"].click();
  const email = find(nodes["label-tables"], (n) => n.tagName === "SELECT" && n.getAttribute("aria-label") === "Label for users.email");
  email.value = "SECRET";
  email.fire("change");
  await nodes["labels-next"].click();
  assert.equal(nodes["ap-counts"].textContent, "2 tables · 1 column marked");
  await nodes.back.click();
  assert.equal(shown(nodes), "s-labels");
  assert.equal(find(nodes["label-tables"], (n) => n.tagName === "SELECT" && n.getAttribute("aria-label") === "Label for users.email").value, "SECRET");
  await nodes.back.click();
  assert.equal(shown(nodes), "s-tables");
  assert.equal(nodes["tables-count"].textContent, "2 of 3");
  await nodes.back.click();
  assert.equal(shown(nodes), "s-paste");
  assert.equal(flow.holdsConnectionString, false);
  await nodes.back.click();
  assert.equal(shown(nodes), "s-passkey");
  assert.equal(nodes["passkey-go"].textContent, "Continue");
});

test("without a code in the link, the paste box reads one; a bad code shows the refusal", async () => {
  const nodes = fakeDocument();
  let describes = 0;
  const { calls, fetchFn } = service({
    DescribeSetup: () => (++describes === 1
      ? { status: 400, body: refusalBody("invalid_argument", "DAMAGED", "This setup code is damaged; copy it again.") }
      : { body: { summary: summary("INSTALL"), challenge: challenge() } }),
  });
  const { ready } = start(env(fetchFn, credentials(), ""));
  await ready;
  assert.equal(calls.length, 0);
  assert.equal(shown(nodes), "s-code");
  nodes["code-paste"].value = "no code here";
  await nodes["code-read"].click();
  assert.equal(calls.length, 0);
  assert.match(nodes["code-status"].textContent, /No setup code found/);
  nodes["code-paste"].value = `Here it is: ${CODE}`;
  await nodes["code-read"].click();
  assert.match(nodes["code-status"].textContent, /damaged; copy it again/);
  assert.equal(shown(nodes), "s-code");
  nodes["code-paste"].value = CODE;
  await nodes["code-read"].click();
  assert.equal(shown(nodes), "s-bot");
  assert.deepEqual(calls.map((c) => c.body), [{ code: CODE }, { code: CODE }]);
});

test("Back to the code check and the passkey step rewinds the flow, so the person can go on", async () => {
  const nodes = fakeDocument();
  const { fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: summary("AGENT"), challenge: challenge() } }),
    CheckSetup: () => ({ body: {} }),
  });
  const creds = credentials();
  creds.get = async () => {
    throw Object.assign(new Error("cancelled"), { name: "NotAllowedError" });
  };
  const { flow, ready } = start(env(fetchFn, creds));
  await ready;
  await nodes["same-code"].click();
  await nodes["passkey-go"].click();
  nodes["passkey-skip"].click();
  assert.equal(shown(nodes), "s-paste");
  await nodes.back.click();
  assert.equal(shown(nodes), "s-passkey");
  assert.equal(nodes["passkey-skip"].hidden, false, "I don't have it is offered up front");
  await nodes.back.click();
  assert.equal(shown(nodes), "s-bot");
  await nodes["same-code"].click();
  assert.equal(shown(nodes), "s-passkey");
  await nodes["passkey-go"].click();
  assert.equal(nodes["passkey-skip"].hidden, false);
  nodes["passkey-skip"].click();
  assert.equal(shown(nodes), "s-paste");
  await paste(nodes);
  assert.equal(shown(nodes), "s-doctor");
  assert.equal(flow.step, "questions");
});

test("Back after a passkey was made keeps it and goes on with Continue", async () => {
  const nodes = fakeDocument();
  const { fetchFn } = service({ DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }) });
  const creds = credentials();
  await toPaste(nodes, env(fetchFn, creds));
  await nodes.back.click();
  await nodes.back.click();
  await nodes["same-code"].click();
  assert.equal(nodes["passkey-go"].textContent, "Continue");
  await nodes["passkey-go"].click();
  assert.equal(shown(nodes), "s-paste");
  assert.equal(creds.log.length, 1, "one passkey, never a second");
});

test("a poll answer that arrives after Back neither brings its ticket back nor offers its hold", async () => {
  const nodes = fakeDocument();
  let release;
  const gate = new Promise((r) => (release = r));
  const { fetchFn, methods } = service({
    DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }),
    CheckSetup: () => ({ body: connectOnlyCheck() }),
    HandoffStatus: async () => {
      await gate;
      return { body: { state: "UNKNOWN", ticket: "late-ticket" } };
    },
    OfferAddress: () => assert.fail("no OfferAddress for an abandoned check"),
  });
  const { flow } = await toPaste(nodes, env(fetchFn));
  nodes["database-url"].value = MARKER;
  await submit(nodes["database-url"]);
  assert.equal(shown(nodes), "s-confirm");
  const checking = nodes["confirm-go"].click();
  for (let i = 0; i < 20 && !methods().includes("HandoffStatus"); i++) await new Promise((r) => setTimeout(r, 1));
  assert.equal(shown(nodes), "s-checking");
  await nodes.back.click();
  assert.equal(shown(nodes), "s-paste");
  release();
  await checking;
  assert.equal(shown(nodes), "s-paste");
  assert.equal(flow.holdsTicket, false);
  assert.equal(flow.holdsConnectionString, false);
  assert.deepEqual(methods(), ["DescribeSetup", "CheckSetup", "HandoffStatus"]);
});

// ---- A certificate authority to trust (CONTRACT.md, Trusting a certificate authority on the page) ----

const ROOT = { subject: "CN=Google Cloud SQL Server CA,O=Google\\, Inc,C=US", sha256: "ab".repeat(32), expiresAt: "2035-01-31T00:00:00Z" };
// A connection string to a database reached by its IP address, as Cloud SQL's often is.
const BY_IP = ["postgresql://admin", "Marker-7f3a9c@34.120.1.2:5432/app"].join(":");
const NOT_VERIFIED = "The database's TLS certificate could not be verified, so the password was not sent. Use a host with a certificate from a public authority.";

test("a refusal's certificate authority is read only when every part is well formed", () => {
  const r = refusalFrom(400, refusalBody("failed_precondition", "CERTIFICATE_NOT_VERIFIED", NOT_VERIFIED, 0, ROOT));
  assert.deepEqual(r.trustRoot, ROOT);
  assert.equal(fingerprintText(ROOT.sha256), Array(32).fill("AB").join(":"));
  for (const [name, t] of Object.entries({
    "upper-case fingerprint": { ...ROOT, sha256: "AB".repeat(32) },
    "short fingerprint": { ...ROOT, sha256: "ab".repeat(31) },
    "empty subject": { ...ROOT, subject: "" },
    "long subject": { ...ROOT, subject: "x".repeat(513) },
    "not a date": { ...ROOT, expiresAt: "soon" },
    "not UTC": { ...ROOT, expiresAt: "2035-01-31T00:00:00+01:00" },
    "not an object": "ab",
  })) {
    assert.equal(trustRootFrom("CERTIFICATE_NOT_VERIFIED", t), null, name);
  }
  assert.equal(trustRootFrom("LOGIN_FAILED", ROOT), null, "only the certificate refusals carry one");
  assert.deepEqual(trustRootFrom("TRUST_ROOT_MISMATCH", ROOT), ROOT);
});

// A target code's CheckSetup refused with a certificate authority: the
// question first, nothing sent until the answer; Trust sends its SHA-256
// with CheckSetup and RunSetup.
function trustService(first = ROOT) {
  let checks = 0;
  return service({
    DescribeSetup: () => ({ body: { summary: summary("INSTALL"), challenge: challenge() } }),
    CheckSetup: (req) => (++checks === 1 || req.trustRoot !== first.sha256
      ? { status: 400, body: refusalBody("failed_precondition", "CERTIFICATE_NOT_VERIFIED", NOT_VERIFIED, 0, first) }
      : { body: { questions: [], database: { host: "34.120.1.2", port: 5432, database: "app" }, currentDatabase: "app", sessionUser: "admin" } }),
    RunSetup: () => ({ body: { warnings: [], passkeys: [{ credentialId: CRED_ID, checkCode: BASE_POINT_CODE }] } }),
  });
}

test("the provider's own certificate authority: one confirm step that also trusts it, its fingerprint under Details", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const { calls, fetchFn, methods } = trustService();
  const { flow } = await toPaste(nodes, env(fetchFn));
  await paste(nodes, BY_IP);
  assert.equal(shown(nodes), "s-confirm");
  assert.equal(nodes["confirm-title"].textContent, "Is this your database?");
  assert.equal(nodes["confirm-sub"].textContent,
    "Check these, then continue. Your provider signs its own security certificate, so confirming also trusts it for this database only.");
  assert.deepEqual(facts(nodes), ["Database: app", "Host: 34.120.1.2:5432", "Signed in as: admin", "Certificate: Google Cloud SQL Server CA"]);
  assert.equal(nodes["confirm-details"].hidden, false);
  assert.equal(nodes["confirm-fp"].textContent, `SHA-256: ${fingerprintText(ROOT.sha256)}`);
  assert.equal(nodes["confirm-go"].textContent, "Yes, this is it");
  assert.equal(nodes["confirm-back"].textContent, "No, go back");
  assert.equal(calls.filter((c) => c.method === "CheckSetup").length, 1, "nothing more is sent before the answer");
  assert.equal(calls[1].body.trustRoot, undefined);
  assert.equal(flow.holdsConnectionString, true, "kept while the page asks");
  assert.doesNotMatch(everything(nodes), /Marker-7f3a9c/);

  await nodes["confirm-go"].click();
  assert.equal(calls.at(-1).body.trustRoot, ROOT.sha256);
  assert.equal(shown(nodes), "s-tables");
  await nodes["tables-next"].click();
  await nodes.approve.click();
  const run = calls.at(-1);
  assert.equal(run.method, "RunSetup");
  assert.equal(run.body.trustRoot, ROOT.sha256);
  assert.equal(shown(nodes), "s-done");
  assert.equal(flow.holdsConnectionString, false);
  assert.ok(!methods().includes("HandoffStatus"));
});

test("signed in somewhere else than the string named: the confirm step again, with what the service reached", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: summary("INSTALL"), challenge: challenge() } }),
    CheckSetup: (req) => (req.trustRoot !== ROOT.sha256
      ? { status: 400, body: refusalBody("failed_precondition", "CERTIFICATE_NOT_VERIFIED", NOT_VERIFIED, 0, ROOT) }
      : { body: { questions: [], database: { host: "34.120.1.2", port: 5432, database: "app" }, currentDatabase: "postgres", sessionUser: "admin" } }),
  });
  await toPaste(nodes, env(fetchFn));
  await paste(nodes, BY_IP);
  await nodes["confirm-go"].click();
  assert.equal(shown(nodes), "s-confirm", "asked again");
  assert.deepEqual(facts(nodes), ["Database: postgres", "Host: 34.120.1.2:5432", "Signed in as: admin", "Certificate: Not known"]);
  const sent = calls.length;
  await nodes["confirm-go"].click();
  assert.equal(shown(nodes), "s-tables");
  assert.equal(calls.length, sent);
});

test("No, go back drops the string and sends nothing: no trustRoot without the click", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = trustService();
  const { flow } = await toPaste(nodes, env(fetchFn));
  await paste(nodes, BY_IP);
  const sent = calls.length;
  await nodes["confirm-back"].click();
  assert.equal(shown(nodes), "s-paste");
  assert.equal(calls.length, sent);
  assert.ok(calls.every((c) => c.body.trustRoot === undefined), "nothing was trusted");
  assert.equal(flow.holdsConnectionString, false);
  assert.equal(flow.step, "paste");
});

test("a subject the server chose is shown as text only", async () => {
  const nodes = fakeDocument();
  const evil = { ...ROOT, subject: '<img src=x onerror="alert(1)">' };
  const { fetchFn } = trustService(evil);
  await toPaste(nodes, env(fetchFn));
  await paste(nodes, BY_IP);
  assert.equal(shown(nodes), "s-confirm");
  const cert = nodes["confirm-facts"].children[3].children[1];
  assert.equal(cert.textContent, '<img src=x onerror="alert(1)">');
  assert.equal(cert.children.length, 0);
});

test("a certificate authority that changed: asked again with the refusal's message; a refusal without one goes back to paste", async () => {
  const nodes = fakeDocument();
  const changed = { ...ROOT, sha256: "cd".repeat(32) };
  let checks = 0;
  const { fetchFn } = service({
    DescribeSetup: () => ({ body: { summary: summary("INSTALL"), challenge: challenge() } }),
    CheckSetup: () => {
      checks++;
      if (checks === 1) return { status: 400, body: refusalBody("failed_precondition", "CERTIFICATE_NOT_VERIFIED", NOT_VERIFIED, 0, ROOT) };
      if (checks === 2) return { status: 400, body: refusalBody("failed_precondition", "TRUST_ROOT_MISMATCH", "It changed.", 0, changed) };
      return { status: 400, body: refusalBody("failed_precondition", "TRUST_ROOT_MISMATCH", "It changed.") };
    },
  });
  const { flow } = await toPaste(nodes, env(fetchFn));
  await paste(nodes, BY_IP);
  await nodes["confirm-go"].click();
  assert.equal(shown(nodes), "s-confirm", "asked again");
  assert.equal(nodes["confirm-error"].textContent, "It changed.");
  assert.match(nodes["confirm-fp"].textContent, /CD:CD/);
  await nodes["confirm-go"].click();
  assert.equal(shown(nodes), "s-paste");
  assert.equal(flow.holdsConnectionString, false);
});

test("a bot that sees another certificate authority is told so, not given pooler advice", () => {
  const t = reachText("TRUST_ROOT_MISMATCH", "familite-bot");
  assert.match(t, /^familite-bot's server sees a different certificate authority/);
  assert.match(t, /provider's console/);
  assert.doesNotMatch(t, /pooler/i);
});

test("the page shows a countdown, and at zero only the expired message with no setup steps", async () => {
  const nodes = fakeDocument();
  guardStorage();
  const expiresAt = "2026-11-21T10:00:00Z";
  const { fetchFn } = service({ DescribeSetup: () => ({ body: { summary: { ...summary("INSTALL"), expiresAt }, challenge: challenge() } }) });
  const e = env(fetchFn);
  e.clock.t = Date.parse(expiresAt) - 7 * 60_000;
  const out = start(e);
  await out.ready;
  assert.equal(shown(nodes), "s-bot");
  assert.equal(find(nodes.facts, (n) => n.id === "code-expires-value").textContent, "expires in 7 min");
  e.clock.t = Date.parse(expiresAt);
  out.paintExpiry();
  assert.equal(nodes.error.hidden, false);
  assert.equal(nodes["error-text"].textContent, "This link expired. Ask familite-bot for a new one.");
  for (const id of Object.keys(nodes).filter((id) => id.startsWith("s-"))) {
    assert.equal(nodes[id].hidden, true, id);
  }
  assert.equal(nodes.progress.hidden, true);
});

test("an expired or used or replaced link is refused on open with no setup steps", async () => {
  for (const [reason, message] of [
    ["EXPIRED", "This link expired. Ask familite-bot for a new one."],
    ["ALREADY_USED", "This link was already used. Ask familite-bot for a new one."],
    ["REPLACED", "This link was replaced by a newer link. Ask familite-bot for a new one."],
  ]) {
    const nodes = fakeDocument();
    guardStorage();
    const { fetchFn } = service({
      DescribeSetup: () => ({ status: 400, body: refusalBody(reason === "EXPIRED" ? "invalid_argument" : "failed_precondition", reason, message) }),
    });
    await start(env(fetchFn)).ready;
    assert.equal(nodes.error.hidden, false);
    assert.equal(nodes["error-text"].textContent, message);
    for (const id of Object.keys(nodes).filter((id) => id.startsWith("s-"))) {
      assert.equal(nodes[id].hidden, true, `${reason} ${id}`);
    }
  }
});

test("once the code is confirmed, the run continues after the countdown reaches zero", async () => {
  const nodes = fakeDocument();
  guardStorage();
  const expiresAt = "2026-11-21T10:00:00Z";
  const { fetchFn } = service({ DescribeSetup: () => ({ body: { summary: { ...summary("INSTALL"), expiresAt }, challenge: challenge() } }) });
  const e = env(fetchFn);
  e.clock.t = Date.parse(expiresAt) - 60_000;
  const out = start(e);
  await out.ready;
  await nodes["same-code"].click();
  assert.equal(shown(nodes), "s-passkey");
  e.clock.t = Date.parse(expiresAt);
  out.paintExpiry();
  assert.equal(shown(nodes), "s-passkey");
  assert.equal(nodes.error.hidden, true);
});


// ---- The Remove BasaltDB tab ----

const REMOVE_URL = "postgresql://admin:" + "s3cret-pw@db.example.com/shop";

function removeCheck(over = {}) {
  return { database: "shop", bots: ["ops_bot", "sales_bot"], lines: ["This removes BasaltDB from the database shop."], sql: "DROP SCHEMA IF EXISTS basalt_meta CASCADE;\n", ...over };
}

// shownRemove is the one Remove screen that is not hidden.
function shownRemove(nodes) {
  const on = [...PAGE.keys()].filter((id) => /^r-(paste|trust|checking|review|done)$/.test(id) && !nodes[id].hidden);
  assert.equal(on.length, 1, `remove screens shown: ${on}`);
  return on[0];
}

test("the page has two tabs, Connect a bot first", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const { fetchFn } = service({ DescribeSetup: () => ({ body: { summary: connectOnly(), challenge: challenge() } }) });
  const { ready } = start(env(fetchFn));
  await ready;
  assert.equal(nodes.tabs.hidden, false);
  assert.equal(nodes["tab-connect"].getAttribute("aria-selected"), "true");
  assert.equal(nodes.main.hidden, false);
  assert.equal(nodes.remove.hidden, true);
  await nodes["tab-remove"].click();
  assert.equal(nodes.main.hidden, true);
  assert.equal(nodes.remove.hidden, false);
  assert.equal(shownRemove(nodes), "r-paste");
  await nodes["tab-connect"].click();
  assert.equal(nodes.main.hidden, false);
  assert.equal(shown(nodes), "s-bot", "the connect steps are kept");
});

test("Remove BasaltDB: string, what goes, one press, done", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const { calls, fetchFn, methods } = service({
    CheckRemove: () => ({ body: removeCheck({ sampleSchema: true }) }),
    RunRemove: () => ({ body: { database: "shop", bots: ["ops_bot", "sales_bot"], lines: ["BasaltDB removed from the database shop"] } }),
  });
  start(env(fetchFn, credentials(), "#remove"));
  assert.equal(nodes.remove.hidden, false, "#remove opens the Remove tab");
  assert.deepEqual(methods(), [], "no setup code is read");
  assert.equal(shownRemove(nodes), "r-paste");

  nodes["r-database-url"].value = REMOVE_URL;
  await submit(nodes["r-database-url"]);
  assert.equal(nodes["r-database-url"].value, "", "the box is emptied once read");
  assert.deepEqual(calls[0].body, { databaseUrl: REMOVE_URL });
  assert.equal(shownRemove(nodes), "r-review");
  assert.equal(nodes["r-db-name"].textContent, "shop");
  const items = nodes["r-items"].textContent;
  assert.match(items, /ledger/);
  assert.match(items, /guard/);
  assert.match(items, /ops_bot, sales_bot/);
  assert.match(items, /basalt_demo/);
  assert.match(items, /Your own tables and their rows stay/);
  assert.match(nodes["r-sql"].textContent, /DROP SCHEMA IF EXISTS basalt_meta CASCADE/);

  // One button names the database and its host; no typed name.
  assert.equal(nodes["r-remove"].disabled, false);
  assert.equal(nodes["r-remove"].textContent, "Remove BasaltDB from shop on db.example.com");
  await nodes["r-remove"].click();
  assert.deepEqual(methods(), ["CheckRemove", "RunRemove"]);
  assert.deepEqual(calls[1].body, { databaseUrl: REMOVE_URL }, "no typed name and, without a removal link, no code");
  assert.equal(shownRemove(nodes), "r-done");
  assert.equal(nodes["r-done-title"].textContent, "BasaltDB is removed from shop");
  const steps = nodes["r-steps"].textContent;
  assert.match(steps, /✓ Removed from the database shop/);
  assert.match(steps, /not opened from your bot's removal link/);
  assert.match(steps, /The bot's connection/);
  assert.match(nodes["r-done-bots"].textContent, /ops_bot, sales_bot/);
  assert.ok(!everything(nodes).includes("s3cret-pw"), "the string is on the page nowhere");
});

// A bot's removal link (#remove=<code>): the page names the code's
// database, sends the code with RunRemove, and ticks the bot's computer
// once the engine reports that it removed itself.
test("Remove BasaltDB from a bot's removal link: the bot's computer is ticked on its report", async () => {
  guardStorage();
  const nodes = fakeDocument();
  let polls = 0;
  const { calls, fetchFn, methods } = service({
    DescribeSetup: () => ({ body: { summary: { setupId: "s1", kind: "AGENT", target: { host: "db.example.com", port: 5432, database: "shop" } } } }),
    CheckRemove: () => ({ body: removeCheck() }),
    RunRemove: () => ({ body: { database: "shop", bots: ["sales_bot"], lines: [], ticket: "t1" } }),
    HandoffStatus: () => {
      polls++;
      if (polls === 1) return { body: { state: "UNKNOWN" } };
      if (polls === 2) return { body: { state: "COLLECTED", ticket: "t2", phase: "REMOVED" } };
      return { body: { state: "COLLECTED", ticket: "t3", phase: "REMOVED", removed: { result: "REMOVED", reportedAt: "2026-11-28T10:00:00Z" } } };
    },
    OfferAddress: () => ({ body: { state: "HELD" } }),
  });
  const { ready } = start(env(fetchFn, credentials(), `#remove=${CODE}`));
  await ready;
  assert.equal(nodes.remove.hidden, false, "a removal link opens the Remove tab");
  assert.deepEqual(calls[0].body, { code: CODE });
  assert.equal(nodes["r-title"].textContent, "Remove BasaltDB from shop on db.example.com");
  assert.equal(nodes["r-link"].hidden, false);

  nodes["r-database-url"].value = REMOVE_URL;
  await submit(nodes["r-database-url"]);
  assert.equal(shownRemove(nodes), "r-review");
  await nodes["r-remove"].click();
  const run = calls.find((c) => c.method === "RunRemove");
  assert.deepEqual(run.body, { databaseUrl: REMOVE_URL, code: CODE });
  assert.equal(shownRemove(nodes), "r-done");
  assert.deepEqual(methods().slice(-4), ["HandoffStatus", "OfferAddress", "HandoffStatus", "HandoffStatus"], "UNKNOWN offers the ticket back once");
  assert.equal(calls.at(-1).body.ticket, "t2", "each poll uses the newest ticket");
  assert.equal(nodes["r-done-title"].textContent, "BasaltDB is removed");
  assert.match(nodes["r-steps"].textContent, /✓ Removed from the bot's computer/);
  assert.ok(!everything(nodes).includes("s3cret-pw"));
});

// With a bot's removal link the connect service keeps the database's relay
// access until the bot's computer answered, or within a day (AFTER_BOT):
// the line says so whatever the bot's computer reports, and is never ticked
// as ended, since the page is not told when the access ended.
test("TestRemoveFromARemovalLinkSaysTheRelayAccessEndsAfterTheBot", async () => {
  const cases = [
    [{ state: "COLLECTED", ticket: "t2", phase: "REMOVED", removed: { result: "REMOVED", reportedAt: "2026-11-28T10:00:00Z" } }, /✓ Removed from the bot's computer/],
    [{ state: "COLLECTED", ticket: "t2", phase: "REMOVED", removed: { result: "KEPT", reason: "OTHER_AGENTS", reportedAt: "2026-11-28T10:00:00Z" } }, /serving your other bots/],
    [{ state: "HELD", ticket: "t2", phase: "REMOVED" }, /no answer yet/],
  ];
  for (const [status, computer] of cases) {
    guardStorage();
    const nodes = fakeDocument();
    const { fetchFn } = service({
      DescribeSetup: () => ({ body: { summary: { setupId: "s1", kind: "AGENT", target: { host: "db.example.com", port: 5432, database: "shop" } } } }),
      CheckRemove: () => ({ body: removeCheck({ relayAccess: true }) }),
      RunRemove: () => ({ body: { database: "shop", bots: ["sales_bot"], lines: [], ticket: "t1", relayAccess: true, relayResult: "AFTER_BOT" } }),
      HandoffStatus: () => ({ body: status }),
    });
    const { ready } = start(env(fetchFn, credentials(), `#remove=${CODE}`));
    await ready;
    nodes["r-database-url"].value = REMOVE_URL;
    await submit(nodes["r-database-url"]);
    await nodes["r-remove"].click();
    assert.equal(shownRemove(nodes), "r-done");
    assert.match(nodes["r-steps"].textContent, computer);
    assert.ok(nodes["r-steps"].textContent.includes(REMOVAL_TEXT.relay.afterBot), "the relay line stays after the bot's computer answered");
    assert.ok(!nodes["r-steps"].textContent.includes(REMOVAL_TEXT.relay.ended), "never ticked as ended");
    assert.equal(nodes["r-relay"].hidden, false);
    assert.equal(nodes["r-relay"].textContent, REMOVAL_TEXT.relay.afterBotNote);
    assert.equal(nodes["r-relay"].className, "muted");
  }
});

test("RemoveFlow.waitComputer: a KEPT report names its reason, and no report in time says so", async () => {
  const rpc = { call, Refusal, notPostgres: NOT_POSTGRES };
  const kept = service({ HandoffStatus: () => ({ body: { state: "COLLECTED", removed: { result: "KEPT", reason: "OTHER_AGENTS" } } }) });
  const c = clock();
  let flow = new RemoveFlow({ fetch: kept.fetchFn, rpc, sleep: c.sleep, now: c.now });
  flow.done = { ticket: "t1" };
  assert.equal(await flow.waitComputer(), "OTHER_AGENTS");
  assert.match(computerLine("OTHER_AGENTS"), /serving your other bots/);
  const silent = service({ HandoffStatus: () => ({ body: { state: "HELD", phase: "REMOVED" } }) });
  flow = new RemoveFlow({ fetch: silent.fetchFn, rpc, sleep: c.sleep, now: c.now });
  flow.done = { ticket: "t1" };
  assert.equal(await flow.waitComputer(), "noAnswer");
  assert.ok(c.t >= WAIT_MS, "it waits the whole time");
  assert.equal(removalCode("#remove=" + CODE), CODE);
  assert.equal(removalCode("#remove"), "");
  assert.equal(removeButtonText("shop", ""), "Remove BasaltDB from shop");
});

test("Remove BasaltDB: a refusal drops the string, and the trust step keeps it until answered", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const root = { subject: "CN=Example Root", sha256: "a".repeat(64), expiresAt: "2030-01-01T00:00:00Z" };
  let checks = 0;
  const { calls, fetchFn } = service({
    CheckRemove: () => {
      checks++;
      if (checks === 1) return { status: 412, body: refusalBody("failed_precondition", "CERTIFICATE_NOT_VERIFIED", "not verified", 0, root) };
      if (checks === 2) return { body: removeCheck() };
      return { status: 412, body: refusalBody("failed_precondition", "LOGIN_FAILED", "The database refused the login.") };
    },
    RunRemove: () => ({ status: 400, body: refusalBody("invalid_argument", "ANSWERS_INVALID", "Type the database's name exactly.") }),
  });
  start(env(fetchFn, credentials(), "#remove"));
  nodes["r-database-url"].value = REMOVE_URL;
  await submit(nodes["r-database-url"]);
  assert.equal(shownRemove(nodes), "r-trust");
  assert.match(nodes["r-trust-text"].textContent, /db\.example\.com.*CN=Example Root/);
  await nodes["r-trust-go"].click();
  assert.deepEqual(calls[1].body, { databaseUrl: REMOVE_URL, trustRoot: root.sha256 });
  assert.equal(shownRemove(nodes), "r-review");

  // A refused run goes back to the paste step with the message.
  await nodes["r-remove"].click();
  assert.equal(shownRemove(nodes), "r-paste");
  assert.equal(nodes["r-paste-error"].textContent, "Type the database's name exactly.");

  // A refused check, too; the next paste starts afresh.
  nodes["r-database-url"].value = REMOVE_URL;
  await submit(nodes["r-database-url"]);
  assert.equal(shownRemove(nodes), "r-paste");
  assert.equal(nodes["r-paste-error"].textContent, "The database refused the login.");
  assert.ok(!everything(nodes).includes("s3cret-pw"));
});

test("RemoveFlow refuses a string that is not Postgres without a call, and removes only from the review step", async () => {
  const { fetchFn, methods } = service({ CheckRemove: () => ({ body: removeCheck() }) });
  const flow = new RemoveFlow({ fetch: fetchFn, rpc: { call, Refusal, notPostgres: NOT_POSTGRES } });
  await assert.rejects(flow.checkRemove("mysql://x"), (e) => e.reason === "NOT_POSTGRES");
  await assert.rejects(flow.remove(), /not at the review step/);
  await flow.checkRemove(REMOVE_URL);
  assert.equal(flow.check.host, "db.example.com");
  assert.deepEqual(methods(), ["CheckRemove"]);
  assert.deepEqual(removalItems(removeCheck({ bots: [] })).map((i) => i.kind), ["gone", "gone", "gone", "stays"]);
});

// ---- The Update check (CONTRACT.md, Update on the connect page) ----

const PORTAL_KEY = { credentialId: "cG9ydGFs", label: "iPhone", rpId: "basaltvault.app", createdAt: "2026-11-03T09:00:00Z", lastUsedAt: "2026-11-20T09:00:00Z" };
const LOCAL_KEY = { credentialId: "bG9jYWw", label: "MacBook Pro", rpId: "localhost", createdAt: "2026-11-03T09:00:00Z" };
const UPDATE_COLUMNS = [
  { table: "public.leads", column: "email" },
  { table: "public.leads", column: "phone", class: "UNCLASSIFIED" },
  { table: "public.leads", column: "id", class: "PUBLIC" },
  { table: "public.notes", column: "body", class: "FREE_TEXT" },
];

// updateService answers an AGENT code with a target: CheckSetup with the
// columns and the passkeys given, RevokePasskey with remaining.
function updateService({ passkeys = [PORTAL_KEY, LOCAL_KEY], columns = UPDATE_COLUMNS, remaining = 1, revoke, summaryOf = () => summary("AGENT"), check } = {}) {
  return service({
    DescribeSetup: () => ({ body: { summary: summaryOf(), challenge: challenge() } }),
    CheckSetup: check ?? (() => ({ body: { passkeyNeeded: !passkeys.some((p) => p.rpId === "basaltvault.app"), columns, passkeys, notes: ["Statement timeout now in force: 5000 ms."] } })),
    RevokePasskey: revoke ?? (() => ({ body: { remaining, lines: ["The passkey iPhone is removed."] } })),
    RunSetup: () => ({ body: {} }),
  });
}

async function toCheck(nodes, e) {
  const { flow, ready } = start(e);
  await ready;
  await nodes["same-code"].click();
  assert.equal(nodes["passkey-skip"].hidden, false);
  assert.match(HTML, /<button id="passkey-skip"[^>]*>I don't have it<\/button>/);
  nodes["passkey-skip"].click();
  assert.equal(shown(nodes), "s-paste");
  await paste(nodes);
  assert.equal(shown(nodes), "s-doctor");
  return flow;
}

const rowsOf = (nodes) => nodes["doc-rows"].children.map((r) => r.textContent);

test("an AGENT code shows the check after the paste; Fix these labels only the unlabeled columns, then approves", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn, methods } = updateService();
  const creds = credentials();
  await toCheck(nodes, env(fetchFn, creds));
  assert.equal(creds.log.length, 0, "I don't have it skips the passkey prompt");
  assert.equal(nodes["doc-title"].textContent, "1 thing needs you");
  assert.equal(nodes["doc-sub"].textContent, "Everything else is working.");
  assert.equal(nodes["doc-top"].textContent, "BasaltDB / Setup · app");
  assert.deepEqual(rowsOf(nodes), ["!2 new columns have no labelleads.email, leads.phoneLabel", "✓Passkeys1 device can approveManage"]);
  assert.equal(nodes["doc-go"].textContent, "Fix these");
  await nodes["doc-go"].click();
  assert.equal(shown(nodes), "s-labels");
  const shownCols = [...nodes["label-tables"].walk()].filter((n) => n.tagName === "SPAN" && n.className === "mono").map((n) => n.textContent);
  assert.deepEqual(shownCols, ["leads"], "one table: the one with unlabeled columns");
  nodes["rest-mark"].checked = true;
  nodes["rest-leave"].checked = false;
  await nodes["labels-next"].click();
  assert.equal(shown(nodes), "s-approve");
  await nodes.back.click();
  assert.equal(shown(nodes), "s-labels");
  await nodes.back.click();
  assert.equal(shown(nodes), "s-doctor");
  await nodes["doc-go"].click();
  nodes["rest-mark"].checked = true;
  nodes["rest-leave"].checked = false;
  await nodes["labels-next"].click();
  await nodes.approve.click();
  assert.equal(shown(nodes), "s-done");
  const run = calls.at(-1);
  assert.equal(run.method, "RunSetup");
  assert.deepEqual(run.body.columnClasses.map((c) => `${c.column}:${c.class}:${c.was.class}`), ["email:PUBLIC:UNCLASSIFIED", "phone:PUBLIC:UNCLASSIFIED"]);
  assert.equal(run.body.passkey, undefined, "the database has a portal passkey and none was added");
  assert.equal(nodes["chat-text"].textContent, 'Tell familite-bot "done" so it checks now.');
  assert.ok(!methods().includes("HandoffStatus"), "a code with a target has no hand-off to watch");
});

test("all good: every row ticked, Continue goes straight to the approval", async () => {
  const nodes = fakeDocument();
  const { fetchFn } = updateService({ columns: [{ table: "public.leads", column: "id", class: "PUBLIC" }] });
  await toCheck(nodes, env(fetchFn));
  assert.equal(nodes["doc-title"].textContent, "All good");
  assert.equal(nodes["doc-sub"].textContent, "BasaltDB is running and your agents can connect.");
  assert.deepEqual(rowsOf(nodes), ["✓Every column has a label", "✓Database certificate checked", "✓Passkeys1 device can approveManage"]);
  assert.equal(nodes["doc-go"].textContent, "Continue");
  await nodes["doc-go"].click();
  assert.equal(shown(nodes), "s-approve");
});

test("an UPGRADE code labels every readable column it lists, and no portal passkey is a row", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = updateService({
    passkeys: [LOCAL_KEY],
    summaryOf: () => ({ ...summary("UPGRADE"), write: [], read: [] }),
    columns: [{ table: "public.orders", column: "note" }, { table: "crm.people", column: "dob" }],
  });
  const creds = credentials();
  await toCheck(nodes, env(fetchFn, creds));
  assert.equal(nodes["doc-title"].textContent, "2 things need you");
  assert.deepEqual(rowsOf(nodes), ["!2 new columns have no labelorders.note, crm.people.dobLabel", "!No passkey can approveYour agents' larger writes wait until you add one.Add"]);
  await nodes["doc-go"].click();
  assert.equal(shown(nodes), "s-labels");
  await nodes["labels-next"].click();
  await nodes.approve.click();
  assert.equal(creds.log.at(-1).op, "create", "no portal passkey: the approval makes one");
  const run = calls.at(-1);
  assert.equal(run.body.columnClasses, undefined, "nothing labelled, nothing sent");
  assert.equal(run.body.passkey.credentialId, CRED_ID);
});

test("the passkey list: Manage, Remove with RevokePasskey, the browser told, the last one asks for a new one", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = updateService({ remaining: 0 });
  const signals = [];
  const e = { ...env(fetchFn), PublicKeyCredential: { signalUnknownCredential: async (a) => signals.push(a) } };
  const flow = await toCheck(nodes, e);
  e.clock.t = Date.parse("2026-11-22T12:00:00Z");
  const manage = find(nodes["doc-rows"], (n) => n.tagName === "BUTTON" && n.textContent === "Manage");
  manage.click();
  assert.equal(shown(nodes), "s-passkeys");
  assert.deepEqual(nodes["pk-list"].children.map((r) => r.textContent), [
    "iPhoneAdded 3 Nov · used 2 days agoRemove",
    "MacBook ProAdded 3 Nov on localhost · used neverRemove",
  ]);
  find(nodes["pk-list"].children[0], (n) => n.textContent === "Remove").click();
  assert.equal(shown(nodes), "s-revoke");
  assert.deepEqual(nodes["revoke-lines"].children.map((l) => l.textContent), [
    "This removes the passkey iPhone, added 3 Nov. It can no longer approve writes or sign undos.",
    "It is the last passkey for this site: until you add one, your agents' held writes and undos wait.",
  ]);
  await nodes["revoke-go"].click();
  const rv = calls.at(-1);
  assert.equal(rv.method, "RevokePasskey");
  assert.deepEqual(rv.body, { code: CODE, databaseUrl: MARKER, credentialId: PORTAL_KEY.credentialId });
  assert.deepEqual(signals, [{ rpId: "basaltvault.app", credentialId: PORTAL_KEY.credentialId }]);
  assert.equal(shown(nodes), "s-addpk");
  assert.equal(nodes["addpk-lead"].textContent, "Add a passkey so your agents' writes and undos can be approved again.");
  assert.equal(flow.holdsConnectionString, true, "the string stays for the fixes that follow");
  await nodes["addpk-go"].click();
  assert.equal(shown(nodes), "s-doctor");
  assert.equal(nodes["doc-pending"].hidden, false);
  await nodes["doc-go"].click();
  await nodes["labels-next"].click();
  await nodes.approve.click();
  assert.equal(calls.at(-1).method, "RunSetup");
  assert.equal(calls.at(-1).body.passkey.credentialId, CRED_ID, "the new passkey is registered by the approval");
});

test("RevokePasskey: a passkey no longer active keeps the string; another refusal drops it", async () => {
  const nodes = fakeDocument();
  let reason = "ANSWERS_INVALID";
  const { fetchFn } = updateService({
    revoke: () => ({ status: 400, body: refusalBody(reason === "ANSWERS_INVALID" ? "invalid_argument" : "failed_precondition", reason, reason === "ANSWERS_INVALID" ? "This passkey is not active any more. Nothing changed." : "The database refused the login.") }),
  });
  const flow = await toCheck(nodes, env(fetchFn));
  find(nodes["doc-rows"], (n) => n.textContent === "Manage").click();
  find(nodes["pk-list"].children[1], (n) => n.textContent === "Remove").click();
  assert.equal(nodes["revoke-lines"].children.length, 1, "a localhost passkey is not the last for this site");
  await nodes["revoke-go"].click();
  assert.equal(shown(nodes), "s-revoke");
  assert.equal(nodes["revoke-error"].textContent, "This passkey is not active any more. Nothing changed.");
  assert.equal(flow.holdsConnectionString, true);
  reason = "LOGIN_FAILED";
  await nodes["revoke-go"].click();
  assert.equal(shown(nodes), "s-paste");
  assert.match(nodes["paste-error"].textContent, /refused the login/);
  assert.equal(flow.holdsConnectionString, false);
});

// The bot's pin (CONTRACT.md, Trusting a certificate authority on the page).
function pinService(trustPin) {
  let checks = 0;
  return updateService({
    summaryOf: () => ({ ...summary("AGENT"), trustPin }),
    check: (req) => {
      checks++;
      if (req.trustRoot !== ROOT.sha256) return { status: 412, body: refusalBody("failed_precondition", "CERTIFICATE_NOT_VERIFIED", NOT_VERIFIED, 0, ROOT) };
      return { body: { columns: [], passkeys: [PORTAL_KEY], database: { host: "db.example.com", port: 5432, database: "app" }, currentDatabase: "app", sessionUser: "admin" } };
    },
  });
}

test("the bot's pin matches: the confirm step says so, and still waits for the click", async () => {
  const nodes = fakeDocument();
  const { calls, fetchFn } = pinService(ROOT.sha256);
  const { ready } = start(env(fetchFn));
  await ready;
  await nodes["same-code"].click();
  nodes["passkey-skip"].click();
  await paste(nodes);
  assert.equal(shown(nodes), "s-confirm");
  assert.equal(nodes["confirm-title"].textContent, "Is this your database?");
  assert.equal(nodes["confirm-sub"].textContent, "Check these, then continue.");
  assert.equal(nodes["confirm-ok"].textContent, "✓ Matches what familite-bot trusts");
  assert.equal(nodes["confirm-ok"].hidden, false);
  assert.equal(calls.at(-1).body.trustRoot, undefined, "no trust before the click");
  await nodes["confirm-go"].click();
  assert.equal(shown(nodes), "s-doctor");
  assert.equal(calls.at(-1).body.trustRoot, ROOT.sha256);
  await nodes["doc-go"].click();
  await nodes.approve.click();
  assert.equal(calls.at(-1).method, "RunSetup");
  assert.equal(calls.at(-1).body.trustRoot, ROOT.sha256);
});

test("the bot's pin differs: the cautious words, the weaker button, and Stop here drops the string", async () => {
  const nodes = fakeDocument();
  const was = "cd".repeat(32);
  const { calls, fetchFn } = pinService(was);
  const { flow, ready } = start(env(fetchFn));
  await ready;
  await nodes["same-code"].click();
  nodes["passkey-skip"].click();
  await paste(nodes);
  assert.equal(shown(nodes), "s-confirm");
  assert.equal(nodes["confirm-title"].textContent, "Is this still your database?");
  assert.equal(nodes["confirm-sub"].textContent, "The certificate now comes from someone new. Check with your provider first. Your agents stay paused.");
  assert.equal(nodes["confirm-before"].textContent, `Before: SHA-256 ${fingerprintText(was)}`, "the code carries the pin, not its issuer");
  assert.equal(nodes["confirm-ok"].hidden, true, "never \"Same issuer\" without the old issuer");
  assert.equal(nodes["confirm-go"].textContent, "Trust it anyway");
  assert.equal(nodes["confirm-go"].className, "secondary");
  assert.equal(nodes["confirm-back"].textContent, "Stop here");
  await nodes["confirm-back"].click();
  assert.equal(shown(nodes), "s-paste");
  assert.equal(flow.holdsConnectionString, false);
  await paste(nodes);
  await nodes["confirm-go"].click();
  assert.equal(shown(nodes), "s-doctor");
  assert.equal(calls.at(-1).body.trustRoot, ROOT.sha256);
});

test("a code without a readable pin asks the plain question", async () => {
  const nodes = fakeDocument();
  const { fetchFn } = pinService("not-a-pin");
  const { ready } = start(env(fetchFn));
  await ready;
  await nodes["same-code"].click();
  nodes["passkey-skip"].click();
  await paste(nodes);
  assert.equal(shown(nodes), "s-confirm");
  assert.equal(nodes["confirm-ok"].hidden, true);
  assert.match(nodes["confirm-sub"].textContent, /Your provider signs its own security certificate/);
});
const working = (n, label) => {
  assert.equal(n.getAttribute("aria-busy"), "true");
  assert.equal(n.textContent, label);
  assert.equal(n.disabled, true);
};
const rested = (n, label) => {
  assert.notEqual(n.getAttribute("aria-busy"), "true");
  assert.equal(n.textContent, label);
  assert.equal(n.disabled, false);
};

function held() {
  let gate = Promise.resolve();
  return {
    wait: () => gate,
    hold() {
      let release;
      gate = new Promise((r) => { release = r; });
      return release;
    },
  };
}

function prompting() {
  const creds = credentials();
  const out = { creates: 0, gets: 0, creds };
  creds.create = () => {
    out.creates++;
    return new Promise((resolve, reject) => { out.answer = { resolve, reject }; });
  };
  creds.get = () => {
    out.gets++;
    return new Promise((resolve, reject) => { out.answer = { resolve, reject }; });
  };
  out.ok = () => credentials().create({});
  out.cancel = () => Object.assign(new Error("x"), { name: "NotAllowedError" });
  return out;
}

test("the connect page's code, passkey, check, confirm and approve buttons show a spinner and a working label, and a second press sends nothing", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const h = held();
  let polls = 0;
  const { calls, fetchFn } = service({
    DescribeSetup: async () => {
      await h.wait();
      return { body: { summary: connectOnly(), challenge: challenge() } };
    },
    CheckSetup: async () => {
      await h.wait();
      return { body: connectOnlyCheck() };
    },
    HandoffStatus: () => {
      polls++;
      return { body: { state: "HELD", phase: "PREVIEW", ticket: `${PREVIEW_TICKET}${polls}`, reach: { result: "REACHABLE", reportedAt: "2026-11-20T10:00:15Z" } } };
    },
    RunSetup: async () => {
      await h.wait();
      return { status: 500, body: refusalBody("failed_precondition", "LOGIN_FAILED", "The database refused the login.") };
    },
  });
  const p = prompting();
  start(env(fetchFn, p.creds, ""));
  assert.equal(shown(nodes), "s-code");

  nodes["code-read"].textContent = "Continue";
  nodes["code-paste"].value = CODE;
  let release = h.hold();
  const read = nodes["code-read"].click();
  working(nodes["code-read"], "Checking…");
  assert.equal(nodes["busy-status"].textContent, "Checking…");
  nodes["code-paste"].value = CODE;
  await nodes["code-read"].click();
  assert.equal(calls.length, 1, "a second press sends nothing");
  release();
  await read;
  rested(nodes["code-read"], "Continue");
  assert.equal(nodes["busy-status"].textContent, "");
  assert.equal(shown(nodes), "s-bot");
  await nodes["same-code"].click();

  const create = nodes["passkey-go"].textContent;
  const first = nodes["passkey-go"].click();
  working(nodes["passkey-go"], "Waiting for your passkey…");
  await nodes["passkey-go"].click();
  assert.equal(p.creates, 1, "a second press opens no second prompt");
  p.answer.reject(p.cancel());
  await first;
  rested(nodes["passkey-go"], create);
  assert.match(nodes["passkey-status"].textContent, /cancelled or timed out/);
  const second = nodes["passkey-go"].click();
  working(nodes["passkey-go"], "Waiting for your passkey…");
  p.answer.resolve(await p.ok());
  await second;
  rested(nodes["passkey-go"], create);
  assert.equal(shown(nodes), "s-paste");

  nodes["database-url"].value = MARKER;
  release = h.hold();
  await submit(nodes["database-url"]);
  assert.equal(nodes["database-url"].disabled, true, "the box is locked while the check runs");
  assert.equal(nodes.reveal.disabled, true, "and so is the eye");
  nodes["database-url"].value = MARKER;
  const before = calls.length;
  await submit(nodes["database-url"]);
  assert.equal(calls.length, before, "a second change sends nothing");
  release();
  await submit(nodes["database-url"]);
  assert.equal(nodes["database-url"].disabled, false);
  assert.equal(nodes.reveal.disabled, false);
  assert.equal(shown(nodes), "s-confirm");
  const yes = nodes["confirm-go"].textContent;
  const go = nodes["confirm-go"].click();
  working(nodes["confirm-go"], "Checking…");
  await go;
  rested(nodes["confirm-go"], yes);
  assert.equal(shown(nodes), "s-tables");
  await nodes["tables-next"].click();
  await nodes["labels-next"].click();
  if (shown(nodes) === "s-labels") {
    nodes["rest-mark"].checked = false;
    await nodes["labels-next"].click();
  }
  assert.equal(shown(nodes), "s-approve");

  nodes.approve.textContent = "Approve with passkey";
  release = h.hold();
  const approve = nodes.approve.click();
  working(nodes.approve, "Setting up…");
  const runs = calls.filter((c) => c.method === "RunSetup").length;
  await nodes.approve.click();
  assert.equal(calls.filter((c) => c.method === "RunSetup").length, runs, "a second press sends nothing");
  release();
  await approve;
  rested(nodes.approve, "Approve with passkey");
  assert.match(nodes["paste-error"].textContent, /refused the login/);
});

test("the Remove tab's Continue and Remove buttons show their working labels and come back on a refusal", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const h = held();
  let refuse = true;
  const { calls, fetchFn } = service({
    CheckRemove: async () => {
      await h.wait();
      return refuse ? { status: 400, body: refusalBody("invalid_argument", "LOGIN_FAILED", "The database refused the login.") } : { body: removeCheck() };
    },
    RunRemove: async () => {
      await h.wait();
      return { status: 500, body: refusalBody("failed_precondition", "LOGIN_FAILED", "The database refused the login.") };
    },
  });
  start(env(fetchFn, credentials(), "#remove"));
  nodes["r-database-url"].value = REMOVE_URL;
  let release = h.hold();
  await submit(nodes["r-database-url"]);
  assert.equal(nodes["r-database-url"].disabled, true, "the box is locked while the check runs");
  assert.equal(nodes["r-reveal"].disabled, true, "and so is the eye");
  nodes["r-database-url"].value = REMOVE_URL;
  await submit(nodes["r-database-url"]);
  assert.equal(calls.length, 1, "a second change sends nothing");
  release();
  await submit(nodes["r-database-url"]);
  assert.equal(nodes["r-database-url"].disabled, false);
  assert.equal(nodes["r-reveal"].disabled, false);
  assert.equal(shownRemove(nodes), "r-paste");
  assert.match(nodes["r-paste-error"].textContent, /refused the login/);

  refuse = false;
  nodes["r-database-url"].value = REMOVE_URL;
  await submit(nodes["r-database-url"]);
  assert.equal(shownRemove(nodes), "r-review");
  nodes["r-remove"].textContent = "Remove BasaltDB";
  release = h.hold();
  const remove = nodes["r-remove"].click();
  working(nodes["r-remove"], "Removing BasaltDB…");
  await nodes["r-remove"].click();
  assert.equal(calls.filter((c) => c.method === "RunRemove").length, 1, "a second press sends nothing");
  release();
  await remove;
  assert.notEqual(nodes["r-remove"].getAttribute("aria-busy"), "true");
  assert.equal(nodes["r-remove"].textContent, "Remove BasaltDB");
  assert.equal(shownRemove(nodes), "r-paste");
});

test("a network failure on the connect page ends the busy state and shows the error", async () => {
  guardStorage();
  const nodes = fakeDocument();
  const h = held();
  const fetchFn = async () => {
    await h.wait();
    throw new TypeError("Failed to fetch");
  };
  start(env(fetchFn, credentials(), ""));
  nodes["code-read"].textContent = "Read the code";
  nodes["code-paste"].value = CODE;
  const release = h.hold();
  const pending = nodes["code-read"].click();
  working(nodes["code-read"], "Checking…");
  assert.equal(nodes["busy-status"].textContent, "Checking…");
  release();
  await pending;
  rested(nodes["code-read"], "Read the code");
  assert.equal(nodes["busy-status"].textContent, "");
  assert.notEqual(nodes["code-status"].textContent, "");
});

test("the passkey list's Remove and Create passkey buttons show their working labels, and a refusal or a cancelled prompt puts them back", async () => {
  const nodes = fakeDocument();
  const h = held();
  const { fetchFn } = updateService({
    revoke: async () => {
      await h.wait();
      return { status: 400, body: refusalBody("invalid_argument", "ANSWERS_INVALID", "This passkey is not active any more. Nothing changed.") };
    },
    remaining: 0,
  });
  const p = prompting();
  const e = env(fetchFn, p.creds);
  await toCheck(nodes, e);
  find(nodes["doc-rows"], (n) => n.tagName === "BUTTON" && n.textContent === "Manage").click();
  find(nodes["pk-list"].children[0], (n) => n.textContent === "Remove").click();
  nodes["revoke-go"].textContent = "Remove passkey";
  const release = h.hold();
  const press = nodes["revoke-go"].click();
  working(nodes["revoke-go"], "Removing…");
  await nodes["revoke-go"].click();
  release();
  await press;
  rested(nodes["revoke-go"], "Remove passkey");
  assert.equal(nodes["revoke-error"].textContent, "This passkey is not active any more. Nothing changed.");

  nodes["revoke-cancel"].click();
  nodes["pk-add"].click();
  assert.equal(shown(nodes), "s-addpk");
  const label = nodes["addpk-go"].textContent;
  const add = nodes["addpk-go"].click();
  working(nodes["addpk-go"], "Waiting for your passkey…");
  await nodes["addpk-go"].click();
  assert.equal(p.creates, 1, "a second press opens no second prompt");
  p.answer.reject(p.cancel());
  await add;
  rested(nodes["addpk-go"], label);
  assert.match(nodes["addpk-status"].textContent, /cancelled or timed out/);
});

// ---- Sign-in for a web-only code (CONTRACT.md, Accounts on the connect
// service, Sign-in on the connect page) ----

// WEB_CODE is a connect-only code whose payload says network WEB_ONLY,
// deflated as basalt init writes it. The page never reads its payload: the
// summary's network decides.
const WEB_CODE = `basalt-setup.1.${b64urlEncode(deflateRawSync(Buffer.from(JSON.stringify({ format: 1, setupId: "0199c0de-0000-7000-8000-000000000001", kind: "INSTALL", network: "WEB_ONLY" }))))}.AbCdEf`;
// webOnly is DescribeSetup's summary of a web-only code.
const webOnly = () => ({ ...connectOnly(), network: "WEB_ONLY" });
// The setup fingerprint of summary(), in canonical form.
const NONCE = "3f9a21c07d44e1b290ac";
const TOKEN = "eyJhbGciOiJSUzI1NiJ9.google-id-token-Q7.sig";
const EMAIL = "you@gmail.com";
const CLIENT_ID = "client-1.apps.googleusercontent.com";
const ACCOUNT = { email: EMAIL, maxDatabases: 1, openConnections: 3, dailyBytes: "1073741824" };
const IN_USE = { host: "db.wplmxqhtrzcy.supabase.co" };

function webOnlyService(over = {}) {
  return service({
    DescribeSetup: () => ({ body: { summary: webOnly(), challenge: challenge() } }),
    ExchangeSignIn: () => ({ body: { idToken: TOKEN, email: EMAIL } }),
    CheckSetup: () => ({ body: connectOnlyCheck({ account: ACCOUNT }) }),
    RunSetup: () => ({ body: { passkeys: [{ credentialId: CRED_ID, label: "", checkCode: BASE_POINT_CODE }], ticket: SETUP_TICKET } }),
    HandoffStatus: () => ({ body: { state: "COLLECTED", phase: "SET_UP", collectedAt: "2026-11-20T10:01:00Z", ticket: SETUP_TICKET } }),
    ...over,
  });
}

function webEnv(fetchFn, over = {}) {
  const e = env(fetchFn, credentials(), `#${WEB_CODE}`);
  e.googleClientId = CLIENT_ID;
  e.went = [];
  e.navigate = (url) => e.went.push(url);
  return Object.assign(e, over);
}

// leave opens a web-only code's link and presses Continue with Google.
async function leave(svc, guard) {
  const nodes = fakeDocument();
  const e = webEnv(svc.fetchFn);
  const out = start(e);
  await out.ready;
  assert.equal(shown(nodes), "s-signin");
  await nodes["signin-go"].click();
  assert.equal(e.went.length, 1);
  return { nodes, e, out, url: new URL(e.went[0]), kept: JSON.parse(guard.kept.get(SIGNIN_KEY)) };
}

// comeBack loads the page again as Google's return. Its location is live,
// as a browser's: history.replaceState changes what it reads.
async function comeBack(svc, search) {
  const nodes = fakeDocument();
  const location = { origin: PORTAL, hash: "", pathname: "/connect/", search };
  const replaced = [];
  const history = {
    replaceState: (state, title, url) => {
      replaced.push(url);
      location.search = "";
    },
  };
  const e = webEnv(svc.fetchFn, { location, history, replaced });
  const out = start(e);
  await out.ready;
  return { nodes, e, out, flow: out.flow };
}

// signedIn takes a web-only code through the sign-in and the passkey to
// the paste step.
async function signedIn(svc, guard) {
  const { url, kept } = await leave(svc, guard);
  const back = await comeBack(svc, `?state=${url.searchParams.get("state")}&code=goog-code&scope=openid+email`);
  assert.equal(shown(back.nodes), "s-bot");
  await back.nodes["same-code"].click();
  await back.nodes["passkey-go"].click();
  assert.equal(shown(back.nodes), "s-paste");
  return { ...back, kept };
}

// toApprove pastes the string and goes on to the approve step.
async function toApprove(nodes) {
  await paste(nodes);
  assert.equal(shown(nodes), "s-tables");
  await nodes["tables-next"].click();
  if (shown(nodes) === "s-labels") await nodes["labels-next"].click();
  assert.equal(shown(nodes), "s-approve");
}

const accountRefusal = (status, code, reason, extra = {}) => ({ status, body: JSON.stringify({ code, message: "m", details: [{ type: "basalt.connect.v1.Refusal", debug: { reason, message: "The service's own words, other@example.com", ...extra } }] }) });

test("summaryNetwork reads WEB_ONLY from the summary only", () => {
  assert.equal(summaryNetwork(webOnly()), "WEB_ONLY");
  assert.equal(summaryNetwork(connectOnly()), "");
  assert.equal(summaryNetwork({ ...connectOnly(), network: "web_only" }), "");
  assert.equal(summaryNetwork(null), "");
});

// The contract's test vector (contract/connect-accounts.md, Signing in);
// pkg/setup's TestFingerprintForms checks the same one.
test("TestFingerprintForms", () => {
  const display = "734b aaea 804e 1065 4148";
  const canonical = "734baaea804e10654148";
  assert.equal(canonicalFingerprint(display), canonical);
  assert.equal(canonicalFingerprint(canonical), canonical);
  assert.equal(displayFingerprint(canonical), display);
  assert.equal(displayFingerprint(display), display);
  for (const bad of ["", "734B AAEA 804E 1065 4148", "734baaea804e1065414", "734baaea804e106541480", "734b-aaea-804e-1065-4148", "734baaea804e1065414g", null]) {
    assert.equal(canonicalFingerprint(bad), "", String(bad));
    assert.equal(displayFingerprint(bad), "", String(bad));
  }
});

test("TestASignInNeedsAFingerprintItCanUseAsTheNonce", async () => {
  const ops = [];
  await assert.rejects(
    beginSignIn({ setupCode: WEB_CODE, fingerprint: "not a fingerprint", clientId: CLIENT_ID, redirectUri: "https://portal.basaltvault.app/connect/" }, { storage: { setItem: (k, v) => ops.push([k, v]) }, navigate: () => assert.fail("went to Google") }),
  );
  assert.deepEqual(ops, [], "nothing stored");
});

test("TestTheReturnLeavesNoQueryInTheAddress", async () => {
  for (const tail of ["&code=goog-code", "&error=access_denied", "x&code=goog-code"]) {
    const guard = guardStorage();
    const svc = webOnlyService();
    const left = await leave(svc, guard);
    const back = await comeBack(svc, `?state=${left.kept.state}${tail}`);
    assert.deepEqual(back.e.replaced, ["/connect/"], `the address is the path alone after ${tail}`);
    assert.equal(back.e.location.search, "");
  }
  // The query was read before it was cleared.
  const guard = guardStorage();
  const svc = webOnlyService();
  const left = await leave(svc, guard);
  const back = await comeBack(svc, `?state=${left.kept.state}&code=goog-code`);
  assert.equal(shown(back.nodes), "s-bot");
  assert.deepEqual(svc.calls.find((c) => c.method === "ExchangeSignIn").body, { code: "goog-code", codeVerifier: left.kept.codeVerifier });
});

// ENGINE_FP is an engine fingerprint: a summary that names an agent and
// carries one makes a database access.
const ENGINE_FP = "aa11 bb22 cc33 dd44 ee55";
// The kinds of code, as DescribeSetup's summary says them: a web-only code
// (a relay access), an AGENT code with a target and a connect-only code
// (each a direct access), and an UPGRADE code (no access).
const KINDS_OF_CODE = {
  relay: () => webOnly(),
  target: () => ({ ...summary("AGENT"), engineFingerprint: ENGINE_FP }),
  connectOnly: () => ({ ...connectOnly(), engineFingerprint: ENGINE_FP }),
  upgrade: () => ({ ...summary("UPGRADE"), write: [], read: [] }),
};
const DIRECT_LEAD = "familite-bot's access to your database will belong to the BasaltVault account you sign in with.";
const NOTE = "We keep your email, your Google account id and the address of the database you connect, in the EU. Never its password or anything in it.";
const SERVICE_WORDS = "The service's own words";

// codeCheck is CheckSetup's answer for any code: all good on the Update
// check, the account it runs under.
const codeCheck = (extra = {}) => ({
  questions: [],
  passkeyNeeded: false,
  database: { host: "db.example.com", port: 5432, database: "app" },
  columns: [{ table: "public.leads", column: "id", class: "PUBLIC" }],
  passkeys: [PORTAL_KEY],
  account: { email: EMAIL },
  ...extra,
});

// codeService is the connect service for any code: s is DescribeSetup's
// summary; RunSetup answers no ticket unless over says otherwise.
function codeService(s, over = {}) {
  return service({
    DescribeSetup: () => ({ body: { summary: s, challenge: challenge() } }),
    ExchangeSignIn: () => ({ body: { idToken: TOKEN, email: EMAIL } }),
    CheckSetup: () => ({ body: codeCheck() }),
    RunSetup: () => ({ body: {} }),
    ...over,
  });
}

// toTargetApprove takes a signed-in AGENT code with a target from the paste
// step through the Update check to the approve step.
async function toTargetApprove(nodes) {
  await paste(nodes);
  assert.equal(shown(nodes), "s-doctor");
  await nodes["doc-go"].click();
  assert.equal(shown(nodes), "s-approve");
}

test("TestWithoutAClientIdARequiredSignInSaysTheSetupCannotFinishHere", async () => {
  const words = "Signing in is not available on this page right now, so this setup cannot finish here. Try again later.";
  for (const at of ["CheckSetup", "RunSetup"]) {
    for (const reason of ["SIGN_IN_REQUIRED", "SIGN_IN_EXPIRED"]) {
      const guard = guardStorage();
      const nodes = fakeDocument();
      const svc = codeService(KINDS_OF_CODE.target(), { CheckSetup: () => ({ body: codeCheck({ account: undefined }) }), [at]: () => accountRefusal(401, "unauthenticated", reason) });
      const { flow } = await toPaste(nodes, webEnv(svc.fetchFn, { googleClientId: "" }));
      if (at === "CheckSetup") await paste(nodes);
      else {
        await toTargetApprove(nodes);
        await nodes.approve.click();
      }
      assert.equal(shown(nodes), "s-paste", `${at} ${reason}`);
      assert.equal(nodes["paste-error"].textContent, words, `${at} ${reason}`);
      assert.ok(!everything(nodes).includes("Sign in to continue"), `${at} ${reason}: no sign-in it cannot offer`);
      assert.ok(!everything(nodes).includes(SERVICE_WORDS));
      assert.equal(nodes.back.hidden, false, "Back is offered");
      assert.equal(flow.holdsConnectionString, false);
      assert.ok(!svc.methods().includes("ExchangeSignIn"));
      assert.deepEqual(guard.log, []);
      await nodes.back.click();
      assert.equal(shown(nodes), "s-passkey");
    }
  }
});

test("TestEveryCodeSignsInBeforeTheConnectionString", async () => {
  const leads = {
    relay: "familite-bot's computer can only reach the web, so its connection to your database will go through BasaltVault's database relay. The relay needs a BasaltVault account.",
    target: DIRECT_LEAD,
    connectOnly: DIRECT_LEAD,
    upgrade: "Sign in with your BasaltVault account to run this setup.",
  };
  const notes = { relay: NOTE, target: NOTE, connectOnly: NOTE, upgrade: "We keep your email and your Google account id, in the EU." };
  for (const [kind, summaryOf] of Object.entries(KINDS_OF_CODE)) {
    const guard = guardStorage();
    const svc = codeService(summaryOf());
    const left = await leave(svc, guard);
    assert.equal(left.nodes["signin-title"].textContent, "Sign in to continue", kind);
    assert.equal(left.nodes["signin-lead"].textContent, leads[kind], kind);
    assert.equal(left.nodes["signin-note"].textContent, notes[kind], kind);
    assert.equal(left.nodes["signin-go"].textContent, "Continue with Google", kind);
    assert.equal(left.nodes["signin-error"].hidden, true, kind);
    assert.deepEqual(svc.methods(), ["DescribeSetup"], `${kind}: the sign-in comes right after the code is read`);
    assert.equal(left.kept.setupCode, WEB_CODE, kind);
    assert.equal(left.url.searchParams.get("nonce"), NONCE, kind);
    const back = await comeBack(svc, `?state=${left.kept.state}&code=goog-code`);
    assert.equal(shown(back.nodes), "s-bot", `${kind}: the code check after the sign-in`);
    await back.nodes["same-code"].click();
    await back.nodes["passkey-go"].click();
    assert.equal(shown(back.nodes), "s-paste", kind);
    assert.equal(back.nodes["signed-in"].hidden, false, kind);
    assert.equal(back.nodes["signed-in-email"].textContent, EMAIL, kind);
    assert.equal(back.nodes["signin-off"].hidden, true, kind);
    assert.ok(!svc.methods().includes("CheckSetup"), `${kind}: nothing pasted before the sign-in`);
    await paste(back.nodes);
    assert.equal(svc.calls.find((c) => c.method === "CheckSetup").body.signIn, TOKEN, kind);
    assert.deepEqual(guard.log.map((l) => l[0]), ["set", "get", "remove"], `${kind}: the one key, written before Google and deleted on the return`);
    assert.equal(guard.kept.size, 0, kind);
  }
});

test("TestWithoutAClientIdOnlyAWebOnlyCodeWaitsAndAnyOtherCanBeApproved", async () => {
  // A web-only code: signing in is not available, and nothing is sent.
  const guard = guardStorage();
  const svc = webOnlyService();
  const n = fakeDocument();
  const e = webEnv(svc.fetchFn, { googleClientId: "" });
  await start(e).ready;
  assert.equal(shown(n), "s-signin");
  assert.equal(n["signin-error"].hidden, false);
  assert.equal(n["signin-error"].textContent, ACCOUNT_TEXT.signInUnavailable);
  await n["signin-go"].click();
  assert.equal(n["signin-error"].textContent, ACCOUNT_TEXT.signInUnavailable);
  assert.deepEqual(e.went, []);
  assert.deepEqual(svc.methods(), ["DescribeSetup"]);

  // Every other code goes on without a sign-in: the page says signing in
  // is not available, shows no account line, and Approve is on.
  for (const kind of ["target", "upgrade"]) {
    const nodes = fakeDocument();
    const other = codeService(KINDS_OF_CODE[kind](), { CheckSetup: () => ({ body: codeCheck({ account: undefined }) }) });
    await toPaste(nodes, webEnv(other.fetchFn, { googleClientId: "" }));
    assert.equal(nodes["signed-in"].hidden, true, kind);
    assert.equal(nodes["signin-off"].hidden, false, kind);
    assert.equal(nodes["signin-off"].textContent, "Signing in is not available on this page yet, so this setup runs without a BasaltVault account.", kind);
    await toTargetApprove(nodes);
    assert.equal(nodes["ap-account"].hidden, true, kind);
    assert.equal(nodes["ap-relay"].hidden, true, kind);
    assert.equal(nodes.approve.disabled, false, kind);
    await nodes.approve.click();
    assert.equal(shown(nodes), "s-done", kind);
    assert.ok(other.calls.every((c) => !("signIn" in c.body)), `${kind}: no sign-in is sent`);
    assert.ok(!other.methods().includes("ExchangeSignIn"), kind);
  }
  assert.deepEqual(guard.log, [], "the session storage key was never touched");
});

test("TestBeginSignInStoresExactlyThreeValuesUnderOneKey", async () => {
  const ops = [];
  const storage = { setItem: (k, v) => ops.push([k, v]) };
  const went = [];
  const url = new URL(await beginSignIn({ setupCode: WEB_CODE, fingerprint: "3f9a 21c0 7d44 e1b2 90ac", clientId: CLIENT_ID, redirectUri: "https://portal.basaltvault.app/connect/" }, { storage, navigate: (u) => went.push(u) }));
  assert.equal(ops.length, 1);
  assert.equal(ops[0][0], "basalt.connect.signin");
  const kept = JSON.parse(ops[0][1]);
  assert.deepEqual(Object.keys(kept).sort(), ["codeVerifier", "setupCode", "state"]);
  assert.equal(kept.setupCode, WEB_CODE);
  assert.match(kept.state, /^[A-Za-z0-9_-]{43}$/);
  assert.match(kept.codeVerifier, /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(went, [url.href]);
  assert.equal(url.origin + url.pathname, GOOGLE_AUTHORIZE);
  const q = url.searchParams;
  assert.equal(q.get("client_id"), CLIENT_ID);
  assert.equal(q.get("redirect_uri"), "https://portal.basaltvault.app/connect/");
  assert.equal(q.get("response_type"), "code");
  assert.equal(q.get("scope"), "openid email");
  assert.equal(q.get("state"), kept.state);
  assert.equal(q.get("nonce"), NONCE, "the setup fingerprint in canonical form");
  assert.equal(q.get("code_challenge_method"), "S256");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(kept.codeVerifier)));
  assert.equal(q.get("code_challenge"), b64urlEncode(digest));
  assert.equal(q.has("prompt"), false);

  // The page stores the same three values, for the code it read.
  const guard = guardStorage();
  const left = await leave(webOnlyService(), guard);
  assert.deepEqual(Object.keys(left.kept).sort(), ["codeVerifier", "setupCode", "state"]);
  assert.equal(left.kept.setupCode, WEB_CODE);
  assert.equal(left.url.searchParams.get("nonce"), NONCE);
  assert.deepEqual(guard.log.map((l) => l[0]), ["set"]);
});

test("TestTheConnectionStringIsNeverStored", async () => {
  const guard = guardStorage();
  const svc = webOnlyService();
  const { nodes } = await signedIn(svc, guard);
  await toApprove(nodes);
  await nodes.approve.click();
  assert.equal(shown(nodes), "s-done");
  const written = guard.log.filter((l) => l[0] === "set").map((l) => l[2]).join("\n");
  assert.doesNotMatch(written, /Marker-7f3a9c|postgres/);
  assert.ok(!written.includes(TOKEN), "nor the ID token");
  assert.ok(!written.includes(EMAIL), "nor the email");
  assert.equal(guard.kept.size, 0, "nothing is left stored");
});

test("TestAReturnDeletesTheStoredValuesBeforeAnythingElse", async () => {
  const guard = guardStorage();
  const svc = webOnlyService({
    DescribeSetup: () => {
      assert.equal(guard.kept.has(SIGNIN_KEY), false, "deleted before the first call");
      return { body: { summary: webOnly(), challenge: challenge() } };
    },
  });
  // Store as the page does before it leaves.
  await beginSignIn({ setupCode: WEB_CODE, fingerprint: "3f9a 21c0 7d44 e1b2 90ac", clientId: CLIENT_ID, redirectUri: "https://portal.basaltvault.app/connect/" }, { storage: globalThis.sessionStorage, navigate: () => {} });
  const { state, codeVerifier } = JSON.parse(guard.kept.get(SIGNIN_KEY));
  guard.log.length = 0;
  const back = await comeBack(svc, `?state=${state}&code=goog-code`);
  assert.deepEqual(guard.log.map((l) => l[0]), ["get", "remove"], "read once, then deleted, and nothing else");
  assert.deepEqual(svc.methods(), ["DescribeSetup", "ExchangeSignIn"]);
  assert.deepEqual(svc.calls[1].body, { code: "goog-code", codeVerifier });
  assert.equal(shown(back.nodes), "s-bot");
});

test("TestAReturnWithoutStoredValuesStartsOver", async () => {
  const guard = guardStorage();
  const svc = webOnlyService();
  const back = await comeBack(svc, "?state=abc&code=goog-code");
  assert.equal(shown(back.nodes), "s-code");
  assert.equal(back.nodes["code-status"].textContent, ACCOUNT_TEXT.startOver);
  assert.deepEqual(svc.methods(), [], "nothing is sent to the connect service");
  assert.deepEqual(guard.log.map((l) => l[0]), ["get", "remove"]);
  assert.equal(completeSignIn({ search: "?state=abc&code=c" }, { getItem: () => null, removeItem: () => {} }), null);
});

test("TestAReturnWithAWrongStateStartsOver", async () => {
  const guard = guardStorage();
  const svc = webOnlyService();
  const left = await leave(svc, guard);
  const before = svc.calls.length;
  const back = await comeBack(svc, `?state=${left.kept.state}x&code=goog-code`);
  assert.equal(shown(back.nodes), "s-code");
  assert.equal(back.nodes["code-status"].textContent, ACCOUNT_TEXT.startOver);
  assert.equal(svc.calls.length, before, "nothing is sent to the connect service");
  assert.equal(guard.kept.has(SIGNIN_KEY), false, "the stored values are gone all the same");
});

test("a return where the person cancelled at Google goes back to the sign-in", async () => {
  const guard = guardStorage();
  const svc = webOnlyService();
  const left = await leave(svc, guard);
  const back = await comeBack(svc, `?state=${left.kept.state}&error=access_denied`);
  assert.equal(shown(back.nodes), "s-signin");
  assert.equal(back.nodes["signin-error"].textContent, ACCOUNT_TEXT.cancelled);
  assert.ok(!svc.methods().includes("ExchangeSignIn"));
});

test("TestTheTokenIsSentWithCheckSetupAndRunSetupAndKeptOnlyInMemory", async () => {
  const guard = guardStorage();
  const svc = webOnlyService();
  const { nodes, flow, kept } = await signedIn(svc, guard);
  const ex = svc.calls.find((c) => c.method === "ExchangeSignIn");
  assert.deepEqual(ex.body, { code: "goog-code", codeVerifier: kept.codeVerifier });
  assert.equal(nodes["signed-in"].hidden, false);
  assert.equal(nodes["signed-in-label"].textContent, "Signed in as ");
  assert.equal(nodes["signed-in-email"].textContent, EMAIL);
  assert.equal(nodes["signin-other"].textContent, "Use another account");
  assert.equal(flow.holdsSignIn, true);
  await toApprove(nodes);
  await nodes.approve.click();
  const check = svc.calls.find((c) => c.method === "CheckSetup");
  const run = svc.calls.find((c) => c.method === "RunSetup");
  assert.equal(check.body.signIn, TOKEN);
  assert.equal(run.body.signIn, TOKEN);
  for (const c of svc.calls.filter((x) => !["CheckSetup", "RunSetup"].includes(x.method))) assert.ok(!c.raw.includes(TOKEN), `${c.method} carries no token`);
  assert.ok(!everything(nodes).includes(TOKEN), "the token is on the page nowhere");
  assert.ok(guard.log.every((l) => !String(l[2] ?? "").includes(TOKEN)), "never stored");
});

test("TestAnExpiredSignInReturnsToTheSignInScreen", async () => {
  for (const at of ["CheckSetup", "RunSetup"]) {
    const guard = guardStorage();
    const svc = webOnlyService({ [at]: () => accountRefusal(401, "unauthenticated", "SIGN_IN_EXPIRED") });
    const { nodes, flow } = await signedIn(svc, guard);
    if (at === "CheckSetup") await paste(nodes);
    else {
      await toApprove(nodes);
      await nodes.approve.click();
    }
    assert.equal(shown(nodes), "s-signin", at);
    assert.equal(nodes["signin-error"].textContent, "Your sign-in expired.\nSign in again to continue.");
    assert.equal(flow.holdsSignIn, false);
    assert.equal(flow.holdsConnectionString, false);
    assert.equal(flow.step, "signin");
  }
});

test("TestUseAnotherAccountClearsTheTokenAndThePastedString", async () => {
  const guard = guardStorage();
  const svc = webOnlyService();
  const { nodes, flow, e } = await signedIn(svc, guard);
  nodes["database-url"].value = MARKER;
  await nodes["signin-other"].click();
  assert.equal(flow.holdsSignIn, false);
  assert.equal(flow.email, "");
  assert.equal(nodes["database-url"].value, "", "the box is emptied");
  assert.equal(e.went.length, 1);
  assert.equal(new URL(e.went[0]).searchParams.get("prompt"), "select_account", "Google shows its account chooser");
  assert.equal(JSON.parse(guard.kept.get(SIGNIN_KEY)).setupCode, WEB_CODE);

  // After CheckSetup the string the flow holds is dropped too.
  const svc2 = webOnlyService();
  const f = new Flow({ fetch: svc2.fetchFn, credentials: credentials() });
  await f.describe(WEB_CODE);
  await f.exchangeSignIn("goog-code", "verifier");
  f.confirmBot();
  f.step = "paste";
  await f.checkSetup(MARKER);
  assert.equal(f.holdsConnectionString, true);
  f.signInAgain();
  assert.equal(f.holdsConnectionString, false);
  assert.equal(f.holdsSignIn, false);
  assert.equal(f.check, null);
  assert.equal(f.step, "signin");
});

test("TestTheLimitMessageNamesTheDatabaseAndDisablesApprove", async () => {
  for (const at of ["CheckSetup", "RunSetup"]) {
    const guard = guardStorage();
    const svc = webOnlyService({ [at]: () => accountRefusal(400, "failed_precondition", "DATABASE_LIMIT", { databaseInUse: IN_USE }) });
    const { nodes } = await signedIn(svc, guard);
    if (at === "CheckSetup") await paste(nodes);
    else {
      await toApprove(nodes);
      await nodes.approve.click();
    }
    assert.equal(shown(nodes), "s-approve", at);
    assert.equal(nodes["ap-refused"].hidden, false);
    assert.equal(nodes["ap-refused-title"].textContent, "This account already uses the relay for another database.");
    assert.equal(nodes["ap-refused-text"].textContent, "During the alpha, one account reaches one database through the relay: db.wplmxqhtrzcy.supabase.co. Revoke it in the console, then come back and approve.");
    assert.equal(nodes.approve.disabled, true);
    assert.equal(nodes["ap-relay"].hidden, true);
    assert.equal(nodes["ap-bot"].textContent, "familite-bot");
    assert.equal(nodes["ap-db"].textContent, "db.example.com");
    // Back goes to the paste step, Approve on again after a new check.
    await nodes.back.click();
    assert.equal(shown(nodes), "s-paste", at);
  }
});

test("TestTheOtherAccountMessageDisablesApprove", async () => {
  const guard = guardStorage();
  const svc = webOnlyService({ CheckSetup: () => accountRefusal(403, "permission_denied", "ACCESS_OTHER_ACCOUNT") });
  const { nodes } = await signedIn(svc, guard);
  await paste(nodes);
  assert.equal(shown(nodes), "s-approve");
  assert.equal(nodes["ap-refused-title"].textContent, "This bot's database access belongs to another BasaltVault account.");
  assert.equal(nodes["ap-refused-text"].textContent, "Sign in with the account you set this bot up with, or revoke the access in that account first.");
  assert.equal(nodes.approve.disabled, true);
  assert.ok(!everything(nodes).includes("other@example.com"), "the page's own words, naming no account");
});

test("TestTheRelayNoticeAndTheAccountLineAreAboveApprove", async () => {
  const guard = guardStorage();
  const svc = webOnlyService();
  const { nodes } = await signedIn(svc, guard);
  await toApprove(nodes);
  assert.equal(nodes["ap-relay"].hidden, false);
  assert.equal(nodes["ap-relay-title"].textContent, "Through the database relay.");
  assert.equal(nodes["ap-relay-text"].textContent, "This bot's computer can't reach databases directly. Its encrypted connection to aws-0-eu-central-1.pooler.supabase.com will pass through BasaltVault's database relay.");
  assert.equal(nodes["ap-relay-sees"].textContent, "We can't read it, and any change would be detected and refused. We can see that the connection exists, when, and how much data.");
  assert.equal(nodes["ap-account"].hidden, false);
  assert.equal(nodes["ap-account"].textContent, "Account you@gmail.com · Alpha limits: 1 database, 3 open connections per access, 1 GB a day.");
  assert.equal(nodes.approve.disabled, false);
  const at = (id) => HTML.indexOf(`id="${id}"`);
  assert.ok(at("ap-relay") < at("approve") && at("ap-account") < at("approve"), "above Approve with passkey");
  assert.doesNotMatch(HTML + readFileSync(new URL("./signin.js", import.meta.url), "utf8"), /\bplan\b/i, "no word about plans");

  // No account in CheckSetup's answer: no Approve.
  const guard2 = guardStorage();
  const svc2 = webOnlyService({ CheckSetup: () => ({ body: connectOnlyCheck() }) });
  const two = await signedIn(svc2, guard2);
  await toApprove(two.nodes);
  assert.equal(two.nodes.approve.disabled, true);

  // Any other code: neither.
  guardStorage();
  const n = fakeDocument();
  const other = service({
    DescribeSetup: () => ({ body: { summary: summary("INSTALL"), challenge: challenge() } }),
    CheckSetup: () => ({ body: { questions: [], passkeyNeeded: false, database: { host: "db.example.com", port: 5432, database: "app" } } }),
  });
  await toPaste(n, env(other.fetchFn));
  await paste(n);
  await n["tables-next"].click();
  assert.equal(shown(n), "s-approve");
  assert.equal(n["ap-relay"].hidden, true);
  assert.equal(n["ap-account"].hidden, true);
});

test("TestARefusalAtCollectIsShownWhileWatching", async () => {
  const guard = guardStorage();
  const seen = [];
  let polls = 0;
  let nodesRef = null;
  const answers = [
    { state: "HELD", phase: "SET_UP", ticket: "t1", collectRefusal: { reason: "DATABASE_LIMIT", message: "x", databaseInUse: IN_USE } },
    { state: "HELD", phase: "SET_UP", ticket: "t2", collectRefusal: { reason: "ACCOUNT_SERVICE_UNAVAILABLE", message: "x" } },
    { state: "HELD", phase: "SET_UP", ticket: "t3", collectRefusal: { reason: "ACCOUNT_DELETED", message: "x" } },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t4", collectedAt: "2026-11-20T10:01:00Z" },
  ];
  const svc = webOnlyService({
    HandoffStatus: () => {
      if (polls > 0) seen.push(nodesRef["pickup-text"].textContent);
      return { body: answers[Math.min(polls++, answers.length - 1)] };
    },
  });
  const { nodes } = await signedIn(svc, guard);
  nodesRef = nodes;
  await toApprove(nodes);
  await nodes.approve.click();
  assert.deepEqual(seen, [
    "Your bot can't pick up the address yet: this account already uses the relay for another database (db.wplmxqhtrzcy.supabase.co). Revoke it in the console; your bot keeps trying.",
    "BasaltVault accounts can't be reached right now. Your bot keeps trying.",
    "Your bot can't pick up the address: the BasaltVault account this setup was approved with was deleted. Ask your bot for a new link.",
  ]);
  assert.match(nodes["pickup-text"].textContent, /Your bot picked up the address/);
});

test("TestRemoveShowsTheRelayLineOnlyWhenRelayAccessIsTrue", async () => {
  assert.ok(removalItems(removeCheck({ relayAccess: true, bots: [] })).some((i) => i.text === "This database's access through the BasaltVault database relay"));
  assert.ok(!removalItems(removeCheck({ bots: [] })).some((i) => /relay/.test(i.text)));
  for (const relayAccess of [true, false]) {
    guardStorage();
    const nodes = fakeDocument();
    const { fetchFn } = service({ CheckRemove: () => ({ body: removeCheck({ relayAccess }) }) });
    start(env(fetchFn, credentials(), "#remove"));
    nodes["r-database-url"].value = REMOVE_URL;
    await submit(nodes["r-database-url"]);
    assert.equal(shownRemove(nodes), "r-review");
    assert.equal(/database relay/.test(nodes["r-items"].textContent), relayAccess);
  }
});

test("TestRemoveDoneShowsTheWarningWhenTheRelayAccessWasNotEnded", async () => {
  const cases = [
    [{ relayAccess: true, relayResult: "NOT_ENDED" }, { step: "", note: REMOVAL_TEXT.relay.notEnded, warn: true }],
    [{ relayAccess: true, relayResult: "ENDED" }, { step: "✓ Database relay access ended", note: "This database no longer counts toward your BasaltVault account's limit.", warn: false }],
    [{ relayAccess: true, relayResult: "AFTER_BOT" }, { step: "Database relay access: ends once the bot's computer confirms its removal, or within a day", note: "Your bot uses the relay one last time, to check that its access is gone. Then the relay access ends, and this database no longer counts toward your BasaltVault account's limit.", warn: false }],
    [{}, null],
  ];
  for (const [answer, want] of cases) {
    guardStorage();
    const nodes = fakeDocument();
    const { fetchFn } = service({
      CheckRemove: () => ({ body: removeCheck({ relayAccess: answer.relayAccess === true }) }),
      RunRemove: () => ({ body: { database: "shop", bots: ["sales_bot"], lines: [], ...answer } }),
    });
    start(env(fetchFn, credentials(), "#remove"));
    nodes["r-database-url"].value = REMOVE_URL;
    await submit(nodes["r-database-url"]);
    await nodes["r-remove"].click();
    assert.equal(shownRemove(nodes), "r-done");
    if (!want) {
      assert.equal(nodes["r-relay"].hidden, true);
      assert.doesNotMatch(nodes["r-steps"].textContent, /relay/);
      continue;
    }
    assert.equal(nodes["r-relay"].hidden, false);
    assert.equal(nodes["r-relay"].textContent, want.note);
    assert.equal(nodes["r-relay"].className, want.warn ? "strip warn" : "muted");
    for (const step of [REMOVAL_TEXT.relay.ended, REMOVAL_TEXT.relay.afterBot]) {
      assert.equal(nodes["r-steps"].textContent.includes(step), step === want.step, step);
    }
  }
  assert.equal(REMOVAL_TEXT.relay.notEnded, "We could not end the database relay access right now. It ends by itself within a day, or you can revoke it in the console. The agents' logins are already gone, so nothing can use it.");
  assert.equal(relayDone({ relayAccess: false, relayResult: "ENDED" }), null);
});

test("TestRemoveNeverAsksForSignIn", async () => {
  const guard = guardStorage();
  const nodes = fakeDocument();
  const { fetchFn, calls, methods } = service({
    DescribeSetup: () => ({ body: { summary: { setupId: "s1", kind: "AGENT", target: { host: "db.example.com", port: 5432, database: "shop" } } } }),
    CheckRemove: () => ({ body: removeCheck({ relayAccess: true }) }),
    RunRemove: () => ({ body: { database: "shop", bots: [], lines: [], relayAccess: true, relayResult: "ENDED" } }),
  });
  const e = webEnv(fetchFn, { location: { origin: PORTAL, hash: `#remove=${WEB_CODE}` } });
  await start(e).ready;
  nodes["r-database-url"].value = REMOVE_URL;
  await submit(nodes["r-database-url"]);
  await nodes["r-remove"].click();
  assert.equal(shownRemove(nodes), "r-done");
  assert.ok(!methods().includes("ExchangeSignIn"));
  assert.ok(calls.every((c) => !("signIn" in c.body)));
  assert.equal(nodes["s-signin"].hidden, true);
  assert.deepEqual(e.went, []);
  assert.deepEqual(guard.log, []);
});

// ---- Sign-in for every setup code (CONTRACT.md, Accounts on the connect
// service, Sign-in on the connect page) ----

test("accessOf reads the access a code makes from the summary only", () => {
  assert.equal(accessOf(KINDS_OF_CODE.relay()), "RELAY");
  assert.equal(accessOf(KINDS_OF_CODE.target()), "DIRECT");
  assert.equal(accessOf(KINDS_OF_CODE.connectOnly()), "DIRECT");
  assert.equal(accessOf(KINDS_OF_CODE.upgrade()), "");
  assert.equal(accessOf(summary("AGENT")), "", "a code without an engine names no access");
  assert.equal(accessOf({ ...summary("INSTALL"), network: "WEB_ONLY" }), "", "a code with a target is never a relay access");
  assert.equal(accessOf({ ...summary("INSTALL"), network: "WEB_ONLY", engineFingerprint: ENGINE_FP }), "DIRECT");
  assert.equal(accessOf(null), "");
});

test("TestTheApprovalLineSaysWhoTheAccessWillBelongTo", async () => {
  // A direct access: the account and whose access it will be.
  let guard = guardStorage();
  const direct = codeService(KINDS_OF_CODE.target());
  const one = await signedIn(direct, guard);
  await toTargetApprove(one.nodes);
  assert.equal(one.nodes["ap-relay"].hidden, true);
  assert.equal(one.nodes["ap-account"].hidden, false);
  assert.equal(one.nodes["ap-account"].textContent, "Account you@gmail.com · familite-bot's access to this database will belong to this account.");
  assert.equal(one.nodes.approve.disabled, false);
  await one.nodes.approve.click();
  assert.equal(direct.calls.find((c) => c.method === "RunSetup").body.signIn, TOKEN);

  // A code that makes no access: the account alone.
  guard = guardStorage();
  const upgrade = codeService(KINDS_OF_CODE.upgrade());
  const two = await signedIn(upgrade, guard);
  await toTargetApprove(two.nodes);
  assert.equal(two.nodes["ap-account"].textContent, "Account you@gmail.com");
  assert.equal(two.nodes.approve.disabled, false);

  // Signed in, but CheckSetup named no account: Approve stays off.
  guard = guardStorage();
  const none = codeService(KINDS_OF_CODE.target(), { CheckSetup: () => ({ body: codeCheck({ account: undefined }) }) });
  const three = await signedIn(none, guard);
  await toTargetApprove(three.nodes);
  assert.equal(three.nodes["ap-account"].textContent, ACCOUNT_TEXT.noAccount);
  assert.equal(three.nodes.approve.disabled, true);
});

test("TestTheWordsForEachRefusalOfTheAccountAreThePages", async () => {
  // At CheckSetup, for a direct access.
  const want = {
    SIGN_IN_REQUIRED: { screen: "s-signin", text: "Sign in to continue." },
    SIGN_IN_EXPIRED: { screen: "s-signin", text: "Your sign-in expired.\nSign in again to continue." },
    ACCESS_OTHER_ACCOUNT: { screen: "s-approve", text: "This bot's database access belongs to another BasaltVault account." },
    ACCOUNT_SERVICE_UNAVAILABLE: { screen: "s-paste", text: "BasaltVault accounts can't be reached right now.\nTry again in a minute." },
  };
  for (const [reason, { screen, text }] of Object.entries(want)) {
    const guard = guardStorage();
    const svc = codeService(KINDS_OF_CODE.target(), { CheckSetup: () => accountRefusal(400, "failed_precondition", reason) });
    const { nodes, flow } = await signedIn(svc, guard);
    await paste(nodes);
    assert.equal(shown(nodes), screen, reason);
    const id = { "s-signin": "signin-error", "s-approve": "ap-refused-title", "s-paste": "paste-error" }[screen];
    assert.equal(nodes[id].textContent, text, reason);
    assert.ok(!everything(nodes).includes(SERVICE_WORDS), `${reason}: not the service's message`);
    assert.ok(!everything(nodes).includes("other@example.com"), `${reason}: no other account named`);
    assert.equal(flow.holdsConnectionString, false, reason);
    if (screen === "s-signin") assert.equal(flow.holdsSignIn, false, `${reason}: the token is dropped`);
    if (screen === "s-approve") assert.equal(nodes.approve.disabled, true, reason);
  }
  // Every reason of an account, in each place it can show, is the page's.
  const r = (reason) => ({ reason, message: SERVICE_WORDS });
  for (const reason of ["SIGN_IN_REQUIRED", "SIGN_IN_EXPIRED", "DATABASE_LIMIT", "ACCESS_OTHER_ACCOUNT", "ACCOUNT_DELETED", "REVOKED", "ACCOUNT_SERVICE_UNAVAILABLE"]) {
    for (const words of [refusalText(new Refusal(reason, SERVICE_WORDS)), collectRefusalText(r(reason)), linkRefusalText(r(reason), "familite-bot")]) {
      assert.ok(words !== "" && !words.includes(SERVICE_WORDS), `${reason}: ${words}`);
      assert.doesNotMatch(words, /\bplan\b/i);
    }
  }
});

// linkService answers a signed-in AGENT code with a target whose RunSetup
// returns a set-up ticket; HandoffStatus answers from answers, the last one
// again and again.
function linkService(answers) {
  let polls = 0;
  return codeService(KINDS_OF_CODE.target(), {
    RunSetup: () => ({ body: { ticket: SETUP_TICKET } }),
    HandoffStatus: () => ({ body: answers[Math.min(polls++, answers.length - 1)] }),
    OfferAddress: () => ({ body: {} }),
  });
}

test("TestACodeWithATargetWaitsForTheLinkAfterTheApproval", async () => {
  const guard = guardStorage();
  const svc = linkService([
    { state: "UNKNOWN", ticket: "t1" },
    { state: "HELD", phase: "SET_UP", ticket: "t2" },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t3", collectedAt: "2026-11-20T10:01:00Z" },
  ]);
  const { nodes } = await signedIn(svc, guard);
  await toTargetApprove(nodes);
  await nodes.approve.click();
  assert.equal(shown(nodes), "s-done");
  const after = svc.methods().slice(svc.methods().indexOf("RunSetup") + 1);
  assert.deepEqual(after, ["HandoffStatus", "OfferAddress", "HandoffStatus", "HandoffStatus"], "every 5 seconds, OfferAddress once on UNKNOWN");
  assert.equal(svc.calls.find((c) => c.method === "OfferAddress").body.ticket, "t1", "with the latest ticket");
  assert.equal(nodes["pickup-text"].textContent, "✓ familite-bot is linked to your BasaltVault account.");
  assert.equal(nodes["done-pickup"].hidden, true);
  assert.equal(nodes["chat-text"].textContent, 'Tell familite-bot "done" so it checks now.', "a code with a target asks no database question");
});

test("TestTheLinkWaitShowsLinkingThenItsRefusalInThePagesWords", async () => {
  const guard = guardStorage();
  const seen = [];
  let nodesRef = null;
  let polls = 0;
  const answers = [
    { state: "HELD", phase: "SET_UP", ticket: "t1" },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t2", collectRefusal: { reason: "ACCOUNT_SERVICE_UNAVAILABLE", message: SERVICE_WORDS } },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t3", collectRefusal: { reason: "ACCESS_OTHER_ACCOUNT", message: SERVICE_WORDS } },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t4" },
  ];
  const svc = codeService(KINDS_OF_CODE.target(), {
    RunSetup: () => ({ body: { ticket: SETUP_TICKET } }),
    HandoffStatus: () => {
      if (polls > 0) seen.push([nodesRef["done-pickup"].hidden ? "" : nodesRef["done-pickup"].textContent, nodesRef["pickup-text"].textContent]);
      return { body: answers[Math.min(polls++, answers.length - 1)] };
    },
  });
  const { nodes } = await signedIn(svc, guard);
  nodesRef = nodes;
  await toTargetApprove(nodes);
  await nodes.approve.click();
  assert.deepEqual(seen, [
    ["Linking familite-bot to your account…", ""],
    ["Linking familite-bot to your account…", "BasaltVault accounts can't be reached right now. This page keeps trying while it is open."],
    ["Linking familite-bot to your account…", "familite-bot isn't linked to your account: its database access belongs to another BasaltVault account. Revoke the access in that account, then ask familite-bot to run its setup again and open the new link."],
  ]);
  assert.equal(nodes["pickup-text"].textContent, "✓ familite-bot is linked to your BasaltVault account.");
  assert.ok(!everything(nodes).includes(SERVICE_WORDS));
});

test("TestNoLinkWithinTwoMinutesSaysToCheckTheStatusAndMayBeAnOlderEngine", async () => {
  const guard = guardStorage();
  const svc = linkService([{ state: "HELD", phase: "SET_UP", ticket: "t1" }]);
  const { nodes, e } = await signedIn(svc, guard);
  await toTargetApprove(nodes);
  await nodes.approve.click();
  assert.equal(nodes["pickup-text"].textContent, "familite-bot hasn't picked it up yet. Tell it to check its status. If familite-bot runs an older BasaltDB, it can't link to your account: update it, then ask it to run its setup again and open the new link.");
  assert.equal(nodes["done-pickup"].hidden, true);
  const polls = svc.methods().filter((m) => m === "HandoffStatus").length;
  assert.equal(polls, LATE_MS / 5000 + 1, "it stops asking after 2 minutes");
  assert.ok(e.clock.t <= LATE_MS);
});

test("TestALinkRefusedForTwoMinutesStopsAskingAndKeepsItsWords", async () => {
  const ended = {
    ACCESS_OTHER_ACCOUNT: "familite-bot isn't linked to your account: its database access belongs to another BasaltVault account. Revoke the access in that account, then ask familite-bot to run its setup again and open the new link.",
    // The page stopped asking, so it no longer says it keeps trying.
    ACCOUNT_SERVICE_UNAVAILABLE: "BasaltVault accounts can't be reached right now, so familite-bot isn't linked. Ask familite-bot to run its setup again and open the new link.",
  };
  for (const [reason, words] of Object.entries(ended)) {
    const guard = guardStorage();
    const svc = linkService([{ state: "COLLECTED", phase: "SET_UP", ticket: "t1", collectRefusal: { reason, message: SERVICE_WORDS } }]);
    const { nodes } = await signedIn(svc, guard);
    await toTargetApprove(nodes);
    await nodes.approve.click();
    assert.equal(svc.methods().filter((m) => m === "HandoffStatus").length, LATE_MS / 5000 + 1, `${reason}: it stops asking after 2 minutes`);
    assert.equal(nodes["pickup-text"].textContent, words, reason);
    assert.equal(nodes["done-pickup"].hidden, true, `${reason}: no spinner beside a refusal once the wait ended`);
  }
});

test("TestALinkWaitThatEndsAfterARefusalKeepsTheRefusal", async () => {
  const ended = {
    REVOKED: "familite-bot isn't linked: its database access was revoked in your BasaltVault account. Ask familite-bot to run its setup again and open the new link.",
    // The page stopped asking, so it no longer says it keeps trying.
    ACCOUNT_SERVICE_UNAVAILABLE: "BasaltVault accounts can't be reached right now, so familite-bot isn't linked. Ask familite-bot to run its setup again and open the new link.",
  };
  for (const [reason, words] of Object.entries(ended)) {
    const guard = guardStorage();
    let polls = 0;
    const svc = codeService(KINDS_OF_CODE.target(), {
      RunSetup: () => ({ body: { ticket: SETUP_TICKET } }),
      HandoffStatus: () => (polls++ === 0 ? { body: { state: "COLLECTED", phase: "SET_UP", ticket: "t1", collectRefusal: { reason, message: SERVICE_WORDS } } } : accountRefusal(404, "not_found", "HANDOFF_UNKNOWN")),
    });
    const { nodes } = await signedIn(svc, guard);
    await toTargetApprove(nodes);
    await nodes.approve.click();
    assert.equal(svc.methods().filter((m) => m === "HandoffStatus").length, 2, `${reason}: the second poll ends the wait`);
    assert.equal(nodes["pickup-text"].textContent, words, `${reason}: not that the bot has not picked it up`);
    assert.equal(nodes["done-pickup"].hidden, true, reason);
  }
});


test("TestAnUnknownRefusalWhileWaitingIsThePagesGenericLine", () => {
  for (const reason of ["SOMETHING_NEW", "constructor", "toString"]) {
    assert.equal(linkRefusalText({ reason, message: SERVICE_WORDS }, "familite-bot"), "familite-bot isn't linked yet. Ask familite-bot to run its setup again and open the new link.", reason);
    assert.equal(collectRefusalText({ reason, message: SERVICE_WORDS }), "Your bot can't pick up the address yet. Ask your bot for a new link.", reason);
  }
  assert.equal(ACCOUNT_TEXT.link.refusals.DATABASE_LIMIT, undefined, "a direct access is never refused the relay's limit");
});

test("TestAYesRefusalThatClearsGivesThePickUpLineBack", async () => {
  const guard = guardStorage();
  let polls = 0;
  const lines = [];
  let nodesRef = null;
  const answers = [
    { state: "COLLECTED", phase: "SET_UP", ticket: "t1" },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t2", collectRefusal: { reason: "ACCOUNT_SERVICE_UNAVAILABLE", message: SERVICE_WORDS } },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t3" },
  ];
  const svc = codeService({ ...connectOnly("AGENT"), engineFingerprint: ENGINE_FP }, {
    CheckSetup: () => ({ body: connectOnlyCheck({ account: { email: EMAIL } }) }),
    RunSetup: () => ({ body: { ticket: SETUP_TICKET } }),
    HandoffStatus: () => {
      if (polls > 0 && polls <= answers.length) lines.push(nodesRef["pickup-text"].textContent);
      return { body: answers[Math.min(polls++, answers.length - 1)] };
    },
  });
  const { nodes } = await signedIn(svc, guard);
  nodesRef = nodes;
  await toApprove(nodes);
  await nodes.approve.click();
  const picked = "Your bot picked up the address of Supabase project abcdwxyzqrstuvwxyz01, database postgres. It will ask you in the chat to confirm this database. Once you say yes in the chat, familite-bot is linked to your BasaltVault account.";
  assert.deepEqual(lines, [picked, "BasaltVault accounts can't be reached right now. This page keeps trying while it is open.", picked]);
  assert.equal(nodes["pickup-text"].textContent, picked);
});

test("TestUseAnotherAccountWorksForACodeThatIsNotWebOnly", async () => {
  const guard = guardStorage();
  const svc = codeService(KINDS_OF_CODE.target());
  const { nodes, flow, e } = await signedIn(svc, guard);
  nodes["database-url"].value = MARKER;
  await nodes["signin-other"].click();
  assert.equal(flow.holdsSignIn, false);
  assert.equal(flow.email, "");
  assert.equal(nodes["database-url"].value, "");
  assert.equal(e.went.length, 1);
  assert.equal(new URL(e.went[0]).searchParams.get("prompt"), "select_account");
  assert.equal(JSON.parse(guard.kept.get(SIGNIN_KEY)).setupCode, WEB_CODE);
});

test("TestAnExpiredSignInAtRunSetupReturnsADirectAccessToTheSignIn", async () => {
  const guard = guardStorage();
  const svc = codeService(KINDS_OF_CODE.target(), { RunSetup: () => accountRefusal(401, "unauthenticated", "SIGN_IN_EXPIRED") });
  const { nodes, flow } = await signedIn(svc, guard);
  await toTargetApprove(nodes);
  await nodes.approve.click();
  assert.equal(shown(nodes), "s-signin");
  assert.equal(nodes["signin-error"].textContent, "Your sign-in expired.\nSign in again to continue.");
  assert.equal(nodes["signin-lead"].textContent, DIRECT_LEAD);
  assert.equal(flow.holdsSignIn, false);
  assert.equal(flow.holdsConnectionString, false);
  assert.equal(flow.step, "signin");
});

test("TestAConnectOnlyDirectAccessSaysItLinksOnTheYesAndShowsALaterRefusal", async () => {
  const guard = guardStorage();
  let polls = 0;
  const answers = [
    { state: "COLLECTED", phase: "SET_UP", ticket: "t1", collectedAt: "2026-11-20T10:01:00Z" },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t2" },
    { state: "COLLECTED", phase: "SET_UP", ticket: "t3", collectRefusal: { reason: "REVOKED", message: SERVICE_WORDS } },
  ];
  let picked = "";
  let nodesRef = null;
  const svc = codeService({ ...connectOnly("AGENT"), engineFingerprint: ENGINE_FP }, {
    CheckSetup: () => ({ body: connectOnlyCheck({ account: { email: EMAIL } }) }),
    RunSetup: () => ({ body: { ticket: SETUP_TICKET } }),
    HandoffStatus: () => {
      if (polls === 1) picked = nodesRef["pickup-text"].textContent;
      return { body: answers[Math.min(polls++, answers.length - 1)] };
    },
  });
  const { nodes, e } = await signedIn(svc, guard);
  nodesRef = nodes;
  await toApprove(nodes);
  assert.equal(nodes["ap-account"].textContent, "Account you@gmail.com · familite-bot's access to this database will belong to this account.");
  await nodes.approve.click();
  assert.equal(picked, "Your bot picked up the address of Supabase project abcdwxyzqrstuvwxyz01, database postgres. It will ask you in the chat to confirm this database. Once you say yes in the chat, familite-bot is linked to your BasaltVault account.");
  assert.equal(nodes["pickup-text"].textContent, "familite-bot isn't linked: its database access was revoked in your BasaltVault account. Ask familite-bot to run its setup again and open the new link.");
  assert.ok(e.clock.t >= WATCH_MS, "it keeps asking after the pick-up until the hold ends");
});

test("TestAnUpgradeCodeSaysLinkingNeedsTheBotsOwnSetupLink", async () => {
  const guard = guardStorage();
  const svc = codeService(KINDS_OF_CODE.upgrade(), { RunSetup: () => ({ body: {} }) });
  const { nodes } = await signedIn(svc, guard);
  await toTargetApprove(nodes);
  await nodes.approve.click();
  assert.equal(shown(nodes), "s-done");
  assert.equal(nodes["pickup-text"].textContent, "To link your bot to your account, ask it to run its setup again and open the new link.");
  assert.ok(!svc.methods().includes("HandoffStatus"));
  // Without a sign-in it says nothing of linking.
  const n = fakeDocument();
  const other = codeService(KINDS_OF_CODE.upgrade());
  await toPaste(n, webEnv(other.fetchFn, { googleClientId: "" }));
  await toTargetApprove(n);
  await n.approve.click();
  assert.equal(n["pickup-text"].textContent, "");
});
