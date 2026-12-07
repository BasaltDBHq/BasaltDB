// The connect page's sign-in, for every setup code (CONTRACT.md, Accounts
// on the connect service, Sign-in on the connect page): Google's
// authorization code flow with PKCE, in the same tab. The setup code, the
// state and the PKCE verifier cross the redirect in the tab's session
// storage under one key, written right before the page leaves and deleted
// first thing on its return. Nothing else of the page is ever stored: never
// the connection string, the ID token or the email.
//
// ACCOUNT_TEXT holds every word the page shows about the account, the
// database access, the database relay and the account refusals, in one
// place.
import { b64urlEncode, sha256, utf8 } from "./codec.js";

// SIGNIN_KEY is the one session storage key the page may use.
export const SIGNIN_KEY = "basalt.connect.signin";
export const GOOGLE_AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth";
export const WEB_ONLY = "WEB_ONLY";
// The database access a code makes: through the database relay, direct,
// or none ("").
export const RELAY = "RELAY";
export const DIRECT = "DIRECT";

const RANDOM_BYTES = 32;
const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

const randomText = () => {
  const b = new Uint8Array(RANDOM_BYTES);
  crypto.getRandomValues(b);
  return b64urlEncode(b);
};

// summaryNetwork is the network DescribeSetup's summary names: "WEB_ONLY",
// or "" for any other code. The page never decodes the code itself; the
// connect service refuses a web-only setup without a sign-in whatever the
// page did.
export function summaryNetwork(summary) {
  return summary && typeof summary === "object" && summary.network === WEB_ONLY ? WEB_ONLY : "";
}

// accessOf is the database access a code makes, read from DescribeSetup's
// summary only: a web-only summary without a target makes a relay access,
// one that names an agent and an engine fingerprint a direct access, and
// any other (an UPGRADE code, a code without an engine) none.
export function accessOf(summary) {
  if (!summary || typeof summary !== "object") return "";
  if (summary.network === WEB_ONLY && !summary.target) return RELAY;
  const named = (v) => typeof v === "string" && v !== "";
  return named(summary.agent) && named(summary.engineFingerprint) ? DIRECT : "";
}

// canonicalFingerprint is a setup fingerprint in its canonical form, as the
// sign-in's nonce carries it: 20 lowercase hex digits, no spaces. It takes
// the spaced or the canonical form, and is "" for anything else (Go:
// pkg/setup Canonical).
export function canonicalFingerprint(fp) {
  const c = typeof fp === "string" ? fp.replaceAll(" ", "") : "";
  return /^[0-9a-f]{20}$/.test(c) ? c : "";
}

// displayFingerprint is a setup fingerprint in the form people compare:
// five groups of four lowercase hex digits, "" for anything that is not one
// (Go: pkg/setup Display).
export function displayFingerprint(fp) {
  const c = canonicalFingerprint(fp);
  return c === "" ? "" : c.match(/.{4}/g).join(" ");
}

// beginSignIn keeps exactly { state, codeVerifier, setupCode } under
// SIGNIN_KEY and sends the tab to Google. nonce is the setup fingerprint in
// canonical form, which binds the ID token to this setup; a fingerprint
// that is not one starts no sign-in. chooseAccount asks Google for its
// account chooser ("Use another account"). io is { storage, navigate } (the
// tab's session storage and location.assign in a browser). Returns the
// address it went to.
export async function beginSignIn({ setupCode, fingerprint, clientId, redirectUri, chooseAccount = false }, io = {}) {
  const nonce = canonicalFingerprint(fingerprint);
  if (!setupCode || !nonce || !clientId || !redirectUri) throw new Error("the sign-in is missing a value");
  const storage = io.storage ?? globalThis.sessionStorage;
  const navigate = io.navigate ?? ((url) => globalThis.location.assign(url));
  const state = randomText();
  const codeVerifier = randomText();
  const challenge = b64urlEncode(await sha256(utf8(codeVerifier)));
  const params = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    scope: "openid email",
    state,
    code_challenge: challenge,
    code_challenge_method: "S256",
    nonce,
  });
  if (chooseAccount) params.set("prompt", "select_account");
  storage.setItem(SIGNIN_KEY, JSON.stringify({ state, codeVerifier, setupCode }));
  const url = `${GOOGLE_AUTHORIZE}?${params}`;
  navigate(url);
  return url;
}

// isSignInReturn says whether the address is Google's return to this page:
// a query that carries state, code or error.
export function isSignInReturn(location) {
  const q = new URLSearchParams(typeof location?.search === "string" ? location.search : "");
  return q.has("state") || q.has("code") || q.has("error");
}

// completeSignIn reads the return. The stored values are deleted first,
// whatever follows. With the state the page stored it answers { code,
// codeVerifier, setupCode }, or { error, setupCode } when Google sent no
// code (the person cancelled); null when nothing was stored, the state
// differs, or the return is not one.
export function completeSignIn(location, storage) {
  let raw = null;
  try {
    raw = storage.getItem(SIGNIN_KEY);
  } catch {
    raw = null;
  }
  try {
    storage.removeItem(SIGNIN_KEY);
  } catch {
    // Nothing to delete.
  }
  if (!isSignInReturn(location) || typeof raw !== "string") return null;
  let kept;
  try {
    kept = JSON.parse(raw);
  } catch {
    return null;
  }
  const ok = (v) => typeof v === "string" && v !== "";
  if (!kept || !ok(kept.state) || !ok(kept.codeVerifier) || !ok(kept.setupCode)) return null;
  const q = new URLSearchParams(location.search);
  if (q.get("state") !== kept.state) return null;
  const code = q.get("code");
  if (!ok(code)) return { error: q.get("error") || "NO_CODE", setupCode: kept.setupCode };
  return { code, codeVerifier: kept.codeVerifier, setupCode: kept.setupCode };
}

// bytesText is a daily byte limit in the largest whole unit: 1073741824 is
// "1 GB". proto3 JSON writes the int64 as a string.
export function bytesText(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return "";
  if (n >= GIB && n % GIB === 0) return `${n / GIB} GB`;
  if (n >= MIB && n % MIB === 0) return `${n / MIB} MB`;
  return `${n} bytes`;
}

// accountFrom is CheckSetup's account, or null when it carries none.
export function accountFrom(a) {
  if (!a || typeof a !== "object" || typeof a.email !== "string" || a.email === "") return null;
  const int = (v) => (Number.isInteger(Number(v)) && Number(v) > 0 ? Number(v) : 0);
  return { email: a.email, maxDatabases: int(a.maxDatabases), openConnections: int(a.openConnections), dailyBytes: int(a.dailyBytes) };
}

// databaseInUseText names a DATABASE_LIMIT refusal's database: its host, a
// Supabase project by its ref.
export function databaseInUseText(d) {
  if (!d || typeof d !== "object" || typeof d.host !== "string" || d.host === "") return "";
  const tenant = typeof d.tenant === "string" ? d.tenant : "";
  if (tenant && /^[a-z0-9]{20}$/.test(tenant) && /\.supabase\.(com|co)$/i.test(d.host)) return `Supabase project ${tenant}`;
  return tenant ? `${d.host} (tenant ${tenant})` : d.host;
}

const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

// ACCOUNT_TEXT: every word the page shows about the sign-in, the account,
// the database relay and the account refusals.
export const ACCOUNT_TEXT = {
  signInTitle: "Sign in to continue",
  // signInLead and signInNote by the access the code makes.
  signInLead: (bot, access) => {
    if (access === RELAY) return `${bot}'s computer can only reach the web, so its connection to your database will go through BasaltVault's database relay. The relay needs a BasaltVault account.`;
    if (access === DIRECT) return `${bot}'s access to your database will belong to the BasaltVault account you sign in with.`;
    return "Sign in with your BasaltVault account to run this setup.";
  },
  signInButton: "Continue with Google",
  signInNote: (access) =>
    access === RELAY || access === DIRECT
      ? "We keep your email, your Google account id and the address of the database you connect, in the EU. Never its password or anything in it."
      : "We keep your email and your Google account id, in the EU.",
  signInUnavailable: "Signing in is not available on this page yet. Try again later.",
  // signInOff: a page built without a Google client id runs any code but a
  // web-only one without a sign-in.
  signInOff: "Signing in is not available on this page yet, so this setup runs without a BasaltVault account.",
  // signInNotHere: such a page, when the service needs a sign-in anyway.
  signInNotHere: "Signing in is not available on this page right now, so this setup cannot finish here. Try again later.",
  signingIn: "Signing in…",
  storageBlocked: "This browser blocked what the sign-in needs to come back to this tab. Allow this site's data, or use another browser.",
  cancelled: "The sign-in did not finish. Continue with Google to try again.",
  startOver: "The sign-in could not be finished in this tab, so nothing was sent. Open the link from your bot again.",
  signedInAs: "Signed in as",
  useAnother: "Use another account",
  relayTitle: "Through the database relay.",
  relayText: (host) => `This bot's computer can't reach databases directly. Its encrypted connection to ${host} will pass through BasaltVault's database relay.`,
  relaySees: "We can't read it, and any change would be detected and refused. We can see that the connection exists, when, and how much data.",
  accountLine: (a) => {
    const limits = [];
    if (a.maxDatabases > 0) limits.push(plural(a.maxDatabases, "database", "databases"));
    if (a.openConnections > 0) limits.push(`${plural(a.openConnections, "open connection", "open connections")} per access`);
    const bytes = bytesText(a.dailyBytes);
    if (bytes) limits.push(`${bytes} a day`);
    return limits.length > 0 ? `Account ${a.email} · Alpha limits: ${limits.join(", ")}.` : `Account ${a.email}`;
  },
  // directLine is the account line of a direct access; a code that makes
  // no access shows plainLine.
  directLine: (a, bot) => `Account ${a.email} · ${bot}'s access to this database will belong to this account.`,
  plainLine: (a) => `Account ${a.email}`,
  noAccount: "The connect service did not say which account this runs under. Paste the connection string again to retry.",
  // The refusals of an account, by reason: a title and a line. The page
  // writes these; the service's message is not shown for them.
  refusals: {
    SIGN_IN_REQUIRED: { title: "Sign in to continue.", text: "" },
    SIGN_IN_EXPIRED: { title: "Your sign-in expired.", text: "Sign in again to continue." },
    DATABASE_LIMIT: {
      title: "This account already uses the relay for another database.",
      text: (inUse) => `During the alpha, one account reaches one database through the relay${inUse ? `: ${inUse}` : ""}. Revoke it in the console, then come back and approve.`,
    },
    ACCESS_OTHER_ACCOUNT: {
      title: "This bot's database access belongs to another BasaltVault account.",
      text: "Sign in with the account you set this bot up with, or revoke the access in that account first.",
    },
    ACCOUNT_DELETED: { title: "The BasaltVault account this setup was approved with was deleted.", text: "Ask your bot for a new link." },
    REVOKED: { title: "The database relay access was turned off in your BasaltVault account.", text: "Ask your bot for a new link." },
    ACCOUNT_SERVICE_UNAVAILABLE: { title: "BasaltVault accounts can't be reached right now.", text: "Try again in a minute." },
  },
  // While waiting for the bot to pick up the address: the engine keeps
  // asking, so a refusal there may clear by itself.
  collect: {
    DATABASE_LIMIT: (inUse) => `Your bot can't pick up the address yet: this account already uses the relay for another database${inUse ? ` (${inUse})` : ""}. Revoke it in the console; your bot keeps trying.`,
    ACCESS_OTHER_ACCOUNT: "Your bot can't pick up the address: this bot's database access belongs to another BasaltVault account. Revoke the access in that account; your bot keeps trying.",
    ACCOUNT_DELETED: "Your bot can't pick up the address: the BasaltVault account this setup was approved with was deleted. Ask your bot for a new link.",
    REVOKED: "Your bot can't pick up the address: the database relay access was turned off in your BasaltVault account. Ask your bot for a new link.",
    ACCOUNT_SERVICE_UNAVAILABLE: "BasaltVault accounts can't be reached right now. Your bot keeps trying.",
    SIGN_IN_REQUIRED: "Your bot can't pick up the address: the sign-in for this setup was not accepted. Ask your bot for a new link.",
    SIGN_IN_EXPIRED: "Your bot can't pick up the address: the sign-in for this setup was not accepted. Ask your bot for a new link.",
  },
  // collectOther: any other reason while waiting for the pick-up, in the
  // page's words.
  collectOther: "Your bot can't pick up the address yet. Ask your bot for a new link.",
  // The link of a direct access, after the approval: a code with a target
  // waits for the engine's collect, a connect-only code for the person's
  // yes in the chat.
  link: {
    waiting: (bot) => `Linking ${bot} to your account…`,
    linked: (bot) => `✓ ${bot} is linked to your BasaltVault account.`,
    late: (bot) => `${bot} hasn't picked it up yet. Tell it to check its status. If ${bot} runs an older BasaltDB, it can't link to your account: update it, then ask it to run its setup again and open the new link.`,
    afterYes: (bot) => `Once you say yes in the chat, ${bot} is linked to your BasaltVault account.`,
    upgrade: "To link your bot to your account, ask it to run its setup again and open the new link.",
    // unavailableEnded: the wait of a code with a target ended while the
    // accounts could not be reached.
    unavailableEnded: (bot) => `BasaltVault accounts can't be reached right now, so ${bot} isn't linked. Ask ${bot} to run its setup again and open the new link.`,
    // notYet: any other reason, in the page's words.
    notYet: (bot) => `${bot} isn't linked yet. Ask ${bot} to run its setup again and open the new link.`,
    // A refusal of the account service for the access, by reason.
    refusals: {
      ACCESS_OTHER_ACCOUNT: (bot) => `${bot} isn't linked to your account: its database access belongs to another BasaltVault account. Revoke the access in that account, then ask ${bot} to run its setup again and open the new link.`,
      ACCOUNT_DELETED: (bot) => `${bot} isn't linked: the BasaltVault account this setup was approved with was deleted. Ask ${bot} to run its setup again and open the new link.`,
      REVOKED: (bot) => `${bot} isn't linked: its database access was revoked in your BasaltVault account. Ask ${bot} to run its setup again and open the new link.`,
      ACCOUNT_SERVICE_UNAVAILABLE: () => "BasaltVault accounts can't be reached right now. This page keeps trying while it is open.",
      SIGN_IN_REQUIRED: (bot) => `${bot} isn't linked: the sign-in for this setup was not accepted. Ask ${bot} to run its setup again and open the new link.`,
      SIGN_IN_EXPIRED: (bot) => `${bot} isn't linked: the sign-in for this setup was not accepted. Ask ${bot} to run its setup again and open the new link.`,
    },
  },
};

// ACCOUNT_REASONS are the refusals the page words itself.
export const ACCOUNT_REASONS = new Set(Object.keys(ACCOUNT_TEXT.refusals));

// accountRefusalText is a refusal of the account as one block of text.
export function accountRefusalText(reason, databaseInUse) {
  const r = ACCOUNT_TEXT.refusals[reason];
  if (!r) return "";
  const text = typeof r.text === "function" ? r.text(databaseInUseText(databaseInUse)) : r.text;
  return text ? `${r.title}\n${text}` : r.title;
}

// collectRefusalText is the waiting line for HandoffStatus's collectRefusal.
export function collectRefusalText(r) {
  if (!r || typeof r !== "object") return "";
  const t = Object.hasOwn(ACCOUNT_TEXT.collect, r.reason) ? ACCOUNT_TEXT.collect[r.reason] : undefined;
  if (typeof t === "function") return t(databaseInUseText(r.databaseInUse));
  if (typeof t === "string") return t;
  return ACCOUNT_TEXT.collectOther;
}

// linkRefusalText is the line for HandoffStatus's collectRefusal while the
// page waits for a direct access's link.
export function linkRefusalText(r, bot) {
  if (!r || typeof r !== "object") return "";
  const t = Object.hasOwn(ACCOUNT_TEXT.link.refusals, r.reason) ? ACCOUNT_TEXT.link.refusals[r.reason] : undefined;
  if (typeof t === "function") return t(bot);
  return ACCOUNT_TEXT.link.notYet(bot);
}
