// The portal's account check (CONTRACT.md, Approvals, The portal's account
// check): on the portal, the approval, revert, plugin approval and passkey
// registration pages show nothing of a request until BasaltVault says the
// signed-in account may see it. This module is the only code that knows the
// console: its address, its three calls, its refusals and the sign-in trip.
// On any other origin (the engine's own pages on localhost) it makes no
// call and reads no storage.
//
// The check decides only what the page shows. What approves, reverts or
// signs a plugin approval is still the passkey alone, verified in Postgres.
//
// Nothing of the request goes to the console: a check carries the engine id
// and the agent, a sign-in the kind of page. The link's path and fragment
// stay in this tab's sessionStorage, under one key, across the sign-in.

import { b64urlDecode, PORTAL } from "./codec.js";
import { linkSecret, shortLinkId } from "./local.js";
import { $, busy } from "./page.js";
import { browserFetch } from "./transport.js";

// CONSOLE_API is the console API's origin, compiled in as the portal's own
// origin is; a staging build of the pages names the staging one instead
// (scripts/portal-hosts.mjs).
export const CONSOLE_API = "https://console-api.basaltvault.app";
const SERVICE = "basalt.console.v1.PortalService";

// SIGNIN_KEY is the one sessionStorage key: {path, fragment} of the link,
// written right before the page leaves for the sign-in, read and deleted
// first thing on load.
export const SIGNIN_KEY = "basalt.portal.signin";

// The answers a page acts on. ALLOWED carries the email; every other one is
// a screen of its own.
export const ALLOWED = "ALLOWED";
export const SIGN_IN_REQUIRED = "SIGN_IN_REQUIRED";
export const ACCESS_OTHER_ACCOUNT = "ACCESS_OTHER_ACCOUNT";
export const ACCESS_NOT_LINKED = "ACCESS_NOT_LINKED";
// UNAVAILABLE is every answer that is none of the above: no answer, a 5xx,
// an origin refused, a request the console found invalid. Never allowed.
export const UNAVAILABLE = "UNAVAILABLE";
// LINK_LOST is a landing address with no stored link it accepts: the
// sign-in came back to another tab, a private window or cleared storage.
export const LINK_LOST = "LINK_LOST";
// STORAGE_BLOCKED is a browser that refused to keep the link for the trip.
export const STORAGE_BLOCKED = "STORAGE_BLOCKED";

// The console's RefusalReason numbers (basalt.console.v1.RefusalReason)
// the pages read. SIGN_IN_EXPIRED reads as SIGN_IN_REQUIRED: the screen and
// the way on are the same.
const REFUSAL_REASONS = new Map([
  [1, SIGN_IN_REQUIRED],
  [2, SIGN_IN_REQUIRED],
  [7, ACCESS_OTHER_ACCOUNT],
  [13, ACCESS_NOT_LINKED],
]);
const REFUSAL_TYPE = "basalt.console.v1.Refusal";

// PAGES are the pages that run the check, by the name local.js gives their
// path: the kind the sign-in names, and the landing address the console
// sends the browser back to (CONTRACT.md, Signing in).
export const PAGES = Object.freeze({
  approvals: Object.freeze({ kind: "APPROVAL", landing: "/approvals/", item: true }),
  reverts: Object.freeze({ kind: "REVERT", landing: "/reverts/", item: true }),
  plugins: Object.freeze({ kind: "PLUGIN_APPROVAL", landing: "/plugins/", item: true }),
  register: Object.freeze({ kind: "PASSKEY_REGISTRATION", landing: "/passkeys/register", item: false }),
});

// The request's own rules for a check (the console's CheckPortalAccess):
// an engine id is 22 characters of base64url, an agent at most 50
// characters of lower-case letters, digits and underscores, starting with
// a letter: the longest name an engine accepts and a setup code carries. A name outside these is
// refused by the console, so it is not sent.
const ENGINE_ID = /^[A-Za-z0-9_-]{22}$/;
const AGENT = /^[a-z][a-z0-9_]{0,49}$/;
// MAX_FRAGMENT caps a stored fragment: far above any link the engine gives
// (its link budget is a few kilobytes), so only a broken entry is dropped.
const MAX_FRAGMENT = 65536;
const FRAGMENT = /^(?:#[\x21-\x7e]*)?$/;

// onPortal reports whether the page runs at the portal of the profile it
// was built with: the only place the check runs.
export function onPortal(loc) {
  return loc?.origin === PORTAL;
}

function pageOf(name) {
  const page = PAGES[name];
  if (!page) throw new Error(`no account check for page ${name}`);
  return page;
}

// isLanding reports whether pathname is the page's landing address.
export function isLanding(name, pathname) {
  const { landing } = pageOf(name);
  return pathname === landing || pathname === landing.replace(/\/$/, "");
}

// pathOfPage reports whether path is a link of this page: /<page>/<id> for
// the pages with an id, exactly the landing address for registration.
function pathOfPage(name, path) {
  if (typeof path !== "string") return false;
  if (!pageOf(name).item) return path === PAGES[name].landing;
  return shortLinkId(path, name) !== null;
}

// signInURL is the console's sign-in for the page's kind; choose adds the
// one flag that asks Google for its account chooser.
export function signInURL(name, choose = false) {
  const url = `${CONSOLE_API}/auth/google/start?return=${pageOf(name).kind}`;
  return choose ? `${url}&account=choose` : url;
}

// restoreLink reads and deletes the stored link first, before any call. It
// puts back a stored link of this page (on the landing address, any link
// of the page's kind; elsewhere, only the page's own path) with
// history.replaceState, and drops anything else. It answers "RESTORED",
// LINK_LOST on a landing address with nothing it accepts, or "NONE".
export function restoreLink(name, { location, storage, history }) {
  let raw = null;
  try {
    raw = storage?.getItem(SIGNIN_KEY) ?? null;
  } catch {
    raw = null;
  }
  try {
    storage?.removeItem(SIGNIN_KEY);
  } catch {
    // Nothing to delete, or a browser that blocks storage.
  }
  const landing = isLanding(name, location.pathname);
  const kept = parseKept(raw);
  const fits = kept !== null && pathOfPage(name, kept.path) && (landing || kept.path === location.pathname);
  if (fits) {
    history.replaceState(null, "", kept.path + kept.fragment);
    return "RESTORED";
  }
  return landing && pageOf(name).item ? LINK_LOST : "NONE";
}

function parseKept(raw) {
  if (typeof raw !== "string") return null;
  let kept;
  try {
    kept = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!kept || typeof kept.path !== "string" || typeof kept.fragment !== "string") return null;
  if (kept.fragment.length > MAX_FRAGMENT || !FRAGMENT.test(kept.fragment)) return null;
  return { path: kept.path, fragment: kept.fragment };
}

// goSignIn keeps the link in this tab and leaves for the console's sign-in.
// It answers STORAGE_BLOCKED when the browser will not keep the link, and
// then does not leave.
export function goSignIn(name, { location, storage, navigate }, choose = false) {
  try {
    storage.setItem(SIGNIN_KEY, JSON.stringify({ path: location.pathname, fragment: location.hash }));
  } catch {
    return STORAGE_BLOCKED;
  }
  navigate(signInURL(name, choose));
  return "";
}

// refusalOf reads the reason of a ConnectRPC error body: the console's
// Refusal detail, field 1, from its protobuf bytes. Anything it cannot read
// is UNAVAILABLE.
export function refusalOf(body) {
  const details = Array.isArray(body?.details) ? body.details : [];
  const detail = details.find((d) => d?.type === REFUSAL_TYPE && typeof d.value === "string");
  if (!detail) return UNAVAILABLE;
  let bytes;
  try {
    bytes = b64urlDecode(detail.value.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_"));
  } catch {
    return UNAVAILABLE;
  }
  return REFUSAL_REASONS.get(reasonField(bytes)) ?? UNAVAILABLE;
}

// VARINT_KEY_REASON is field 1 as a varint (1 << 3 | 0); the reason numbers
// fit one byte.
const VARINT_KEY_REASON = 0x08;
const VARINT_MORE = 0x80;

function reasonField(bytes) {
  if (bytes[0] !== VARINT_KEY_REASON || bytes.length < 2 || (bytes[1] & VARINT_MORE) !== 0) return 0;
  return bytes[1];
}

// CALL_TIMEOUT_MS bounds each call to the console: one that has not
// answered by then is UNAVAILABLE, so a held connection shows Try again
// instead of a blank page.
export const CALL_TIMEOUT_MS = 10000;

// post sends one call and reads its answer as { ok, json }, or null when
// none came in time.
async function post(fetchFn, method, body, timeoutMs) {
  const abort = typeof AbortController === "function" ? new AbortController() : null;
  let timer;
  const late = new Promise((resolve) => {
    timer = setTimeout(() => {
      abort?.abort();
      resolve(null);
    }, timeoutMs);
  });
  const sent = (async () => {
    const res = await fetchFn(`${CONSOLE_API}/${SERVICE}/${method}`, {
      method: "POST",
      headers: { "content-type": "application/json", "connect-protocol-version": "1" },
      body: JSON.stringify(body),
      credentials: "include",
      cache: "no-store",
      referrerPolicy: "no-referrer",
      signal: abort?.signal,
    });
    let json = null;
    try {
      json = JSON.parse(await res.text());
    } catch {
      json = null;
    }
    return { ok: res.ok, json };
  })().catch(() => null);
  try {
    return await Promise.race([sent, late]);
  } finally {
    clearTimeout(timer);
  }
}

// consoleClient makes the three calls with the browser's credentials, so
// the console's session cookie (its host's alone) goes with them. Each
// answers { reason: ALLOWED, email } or { reason } with one of the screens.
export function consoleClient(fetchFn, { timeoutMs = CALL_TIMEOUT_MS } = {}) {
  const call = async (method, body) => {
    const got = await post(fetchFn, method, body, timeoutMs);
    if (got === null) return { reason: UNAVAILABLE };
    if (!got.ok) return { reason: refusalOf(got.json) };
    if (typeof got.json?.email !== "string" || got.json.email === "") return { reason: UNAVAILABLE };
    return { reason: ALLOWED, email: got.json.email };
  };
  return {
    // check asks whether the signed-in account owns the access of this
    // engine id and agent. An engine id or agent outside the console's
    // rules (ENGINE_ID, AGENT) is answered not linked and not sent.
    async check(engineId, agent) {
      if (!ENGINE_ID.test(String(engineId)) || !AGENT.test(String(agent))) return { reason: ACCESS_NOT_LINKED };
      return call("CheckPortalAccess", { engineId, agent });
    },
    session: () => call("GetPortalSession", {}),
    // signOut ends the session; signed out or not, the next step signs in
    // again, so its answer is not read.
    async signOut() {
      await post(fetchFn, "SignOutPortal", {}, timeoutMs);
    },
  };
}

// ACCOUNT_TEXT is every sentence of the check a person reads.
export const ACCOUNT_TEXT = Object.freeze({
  signOut: "Sign out",
  signIn: Object.freeze({
    title: "Sign in to continue",
    text: "Approving on the BasaltVault portal needs a BasaltVault account. Your passkey still does the signing.",
    registerText: "Registering a passkey on the BasaltVault portal needs a BasaltVault account. Your passkey is kept by your device or your password manager.",
    button: "Continue with Google",
    note: "We keep your email, your Google account id and the address of the database you connect. Nothing about what you approve here.",
  }),
  otherAccount: Object.freeze({
    title: "This account can't open this request",
    text: "Sign in with the BasaltVault account your agent was set up with.",
    email: (email) => `Signed in as ${email}`,
    button: "Use another account",
  }),
  notLinked: Object.freeze({
    title: "This engine isn't linked to a BasaltVault account yet",
    text: "Ask your agent to run its setup again, then open the new link it gives you and sign in there. Then ask it for a new link to this request.",
  }),
  unavailable: Object.freeze({
    title: "BasaltVault sign-in is not available right now. Try again in a moment.",
    button: "Try again",
  }),
  linkLost: Object.freeze({
    title: "Open the link from your agent again",
    text: "This page came back from the sign-in without the link it was opened with. Open the link your agent gave you again.",
  }),
  storageBlocked: "This browser blocked what the sign-in needs to come back to this tab. Allow this site's data, or use another browser.",
});

// AccountRefusal is a check that did not allow the page: the loader throws
// it so that nothing of the request is shown and no paste box is offered.
export class AccountRefusal extends Error {
  constructor(reason) {
    super(`the account check answered ${reason}`);
    this.name = "AccountRefusal";
    this.reason = reason;
  }
}

export function isAccountRefusal(err) {
  return err?.name === "AccountRefusal";
}

// browserIO is the page's own browser: its address, its tab's storage, its
// history and its network call to the console.
function browserIO() {
  const w = globalThis.window;
  let storage = null;
  try {
    storage = globalThis.sessionStorage ?? null;
  } catch {
    storage = null;
  }
  return {
    location: w?.location,
    storage,
    history: w?.history,
    navigate: (url) => w.location.assign(url),
    reload: () => w.location.reload(),
    fetch: browserFetch,
  };
}

// OPEN is the gate of a page that is not on the portal: it lets everything
// through and makes no call.
const OPEN = Object.freeze({
  portal: false,
  open: true,
  guard: (load) => load,
  refuse: () => {},
});

// accountGate runs the check's first part for the page name, before the
// page loads anything: on the portal it restores a link kept across the
// sign-in, then asks who is signed in. A page whose gate is not open has
// shown its screen and loads nothing. guard(load, agentOf) wraps the page's
// loader, load(hash, keep), which calls keep(session) when it opens a
// session to the engine: a short link's request is checked against the
// console before the loader gives it to the page. A short link that ends
// with no request to check (an error, a link the page refuses) has its
// session closed; its state may show, never its content.
export async function accountGate(name, io = browserIO()) {
  if (!onPortal(io.location)) return OPEN;
  const gate = new Gate(name, io);
  if (restoreLink(name, io) === LINK_LOST) {
    gate.refuse(new AccountRefusal(LINK_LOST));
    return gate;
  }
  const who = await gate.client.session();
  if (who.reason !== ALLOWED) {
    gate.refuse(new AccountRefusal(who.reason));
    return gate;
  }
  gate.signedIn(who.email);
  gate.open = true;
  return gate;
}

class Gate {
  constructor(name, io) {
    this.name = name;
    this.io = io;
    this.client = consoleClient(io.fetch);
    this.portal = true;
    this.open = false;
    this.email = "";
  }

  guard(load, agentOf) {
    return async (hash) => {
      let opened = null;
      const keep = (s) => {
        opened = s;
        return s;
      };
      let out;
      try {
        out = await load(hash, keep);
      } catch (err) {
        opened?.close();
        // A withdrawn request's line is the engine's: it is not shown
        // before the check, which a refusal has no request to make.
        if (err?.reason === "WITHDRAWN") err.personMessage = "";
        throw err;
      }
      const session = out?.relay?.session;
      if (!session) {
        // A short link always ends with a session and a request to check.
        // One that does not (the plugin page refused what the engine sent)
        // shows nothing and offers Try again.
        if (opened === null && linkSecret(hash) === "") return out;
        opened?.close();
        throw new AccountRefusal(UNAVAILABLE);
      }
      const answer = await this.client.check(session.engine?.engineId, agentOf(out.req));
      if (answer.reason === ALLOWED) {
        this.signedIn(answer.email);
        return out;
      }
      session.close();
      throw new AccountRefusal(answer.reason);
    };
  }

  signedIn(email) {
    this.email = email;
    $("account-who").textContent = email;
    $("account-signout").textContent = ACCOUNT_TEXT.signOut;
    $("account-bar").hidden = false;
    wireOnce($("account-signout"), async () => {
      const done = busy($("account-signout"), ACCOUNT_TEXT.signOut);
      if (!done) return;
      await this.client.signOut();
      this.io.reload();
    });
  }

  // refuse shows the screen for err, an AccountRefusal, in the page's place.
  refuse(err) {
    const reason = err.reason;
    for (const id of ["main", "error", "request-box", "paste-box"]) {
      const node = $(id);
      if (node) node.hidden = true;
    }
    if (reason === ACCESS_OTHER_ACCOUNT || reason === ACCESS_NOT_LINKED) $("account-bar").hidden = this.email === "";
    else $("account-bar").hidden = true;
    const screen = screenOf(this.name, reason, this.email);
    $("account-title").textContent = screen.title;
    $("account-text").textContent = screen.text;
    $("account-text").hidden = screen.text === "";
    $("account-email").textContent = screen.email;
    $("account-email").hidden = screen.email === "";
    $("account-note").textContent = screen.note;
    $("account-note").hidden = screen.note === "";
    $("account-status").textContent = "";
    this.button("account-signin", screen.signIn, ACCOUNT_TEXT.signIn.button, () => this.signIn(false));
    this.button("account-other", screen.other, ACCOUNT_TEXT.otherAccount.button, async () => {
      await this.client.signOut();
      this.signIn(true);
    });
    this.button("account-retry", screen.retry, ACCOUNT_TEXT.unavailable.button, () => this.io.reload());
    $("account-gate").hidden = false;
  }

  button(id, shown, label, run) {
    const b = $(id);
    b.textContent = label;
    b.hidden = !shown;
    if (!shown) return;
    wireOnce(b, async () => {
      const done = busy(b, label);
      if (!done) return;
      await run();
      done();
    });
  }

  signIn(choose) {
    if (goSignIn(this.name, this.io, choose) === STORAGE_BLOCKED) $("account-status").textContent = ACCOUNT_TEXT.storageBlocked;
  }
}

// wireOnce adds run as the button's click handler the first time only.
const wired = new WeakSet();
function wireOnce(button, run) {
  if (wired.has(button)) return;
  wired.add(button);
  button.addEventListener("click", run);
}

// screenOf is what the page shows for a refusal: its sentences and which
// of the three buttons it offers.
export function screenOf(name, reason, email = "") {
  const blank = { title: "", text: "", email: "", note: "", signIn: false, other: false, retry: false };
  switch (reason) {
    case SIGN_IN_REQUIRED:
      return {
        ...blank,
        title: ACCOUNT_TEXT.signIn.title,
        text: name === "register" ? ACCOUNT_TEXT.signIn.registerText : ACCOUNT_TEXT.signIn.text,
        note: ACCOUNT_TEXT.signIn.note,
        signIn: true,
      };
    case ACCESS_OTHER_ACCOUNT:
      return {
        ...blank,
        title: ACCOUNT_TEXT.otherAccount.title,
        text: ACCOUNT_TEXT.otherAccount.text,
        email: email ? ACCOUNT_TEXT.otherAccount.email(email) : "",
        other: true,
      };
    case ACCESS_NOT_LINKED:
      return { ...blank, title: ACCOUNT_TEXT.notLinked.title, text: ACCOUNT_TEXT.notLinked.text };
    case LINK_LOST:
      return { ...blank, title: ACCOUNT_TEXT.linkLost.title, text: ACCOUNT_TEXT.linkLost.text };
    default:
      return { ...blank, title: ACCOUNT_TEXT.unavailable.title, retry: true };
  }
}
