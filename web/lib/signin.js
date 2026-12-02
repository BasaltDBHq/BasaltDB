// The connect page's sign-in for a web-only setup code (CONTRACT.md,
// Accounts on the connect service, Sign-in on the connect page): Google's
// authorization code flow with PKCE, in the same tab. The setup code, the
// state and the PKCE verifier cross the redirect in the tab's session
// storage under one key, written right before the page leaves and deleted
// first thing on its return. Nothing else of the page is ever stored: never
// the connection string, the ID token or the email.
//
// ACCOUNT_TEXT holds every word the page shows about the account, the
// database relay and the account refusals, in one place.
import { b64urlDecode, b64urlEncode, sha256, utf8 } from "./codec.js";

// SIGNIN_KEY is the one session storage key the page may use.
export const SIGNIN_KEY = "basalt.connect.signin";
export const GOOGLE_AUTHORIZE = "https://accounts.google.com/o/oauth2/v2/auth";
export const WEB_ONLY = "WEB_ONLY";

// A setup code inflates to far less; anything bigger is not one.
const MAX_CODE_JSON = 64 * 1024;
const RANDOM_BYTES = 32;
const GIB = 1024 * 1024 * 1024;
const MIB = 1024 * 1024;

const randomText = () => {
  const b = new Uint8Array(RANDOM_BYTES);
  crypto.getRandomValues(b);
  return b64urlEncode(b);
};

// codeNetwork is the code's network, read from its own payload: "WEB_ONLY",
// or "" for any other code and for a payload this page cannot read. The
// connect service has already checked the code (DescribeSetup); this only
// picks what the page shows, and the service refuses a web-only setup
// without a sign-in whatever the page did.
export async function codeNetwork(code) {
  try {
    const parts = String(code).split(".");
    if (parts.length !== 4) return "";
    const bytes = b64urlDecode(parts[2]);
    const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
    const reader = stream.getReader();
    const chunks = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > MAX_CODE_JSON) {
        await reader.cancel();
        return "";
      }
      chunks.push(value);
    }
    const all = new Uint8Array(total);
    let at = 0;
    for (const c of chunks) {
      all.set(c, at);
      at += c.length;
    }
    const payload = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(all));
    return payload && typeof payload === "object" && payload.network === WEB_ONLY ? WEB_ONLY : "";
  } catch {
    return "";
  }
}

// beginSignIn keeps exactly { state, codeVerifier, setupCode } under
// SIGNIN_KEY and sends the tab to Google. nonce is the setup fingerprint as
// DescribeSetup's summary gives it, which binds the ID token to this setup.
// chooseAccount asks Google for its account chooser ("Use another
// account"). io is { storage, navigate } (the tab's session storage and
// location.assign in a browser). Returns the address it went to.
export async function beginSignIn({ setupCode, fingerprint, clientId, redirectUri, chooseAccount = false }, io = {}) {
  if (!setupCode || !fingerprint || !clientId || !redirectUri) throw new Error("the sign-in is missing a value");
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
    nonce: fingerprint,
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
  signInLead: (bot) => `${bot}'s computer can only reach the web, so its connection to your database will go through BasaltVault's database relay. The relay needs a BasaltVault account.`,
  signInButton: "Continue with Google",
  signInNote: "We keep your email, your Google account id and the address of the database you connect, in the EU. Never its password or anything in it. Approving and reverting never need an account.",
  signInUnavailable: "Signing in is not available on this page yet. Try again later.",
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
  const t = ACCOUNT_TEXT.collect[r.reason];
  if (typeof t === "function") return t(databaseInUseText(r.databaseInUse));
  if (typeof t === "string") return t;
  return typeof r.message === "string" ? r.message : "";
}
