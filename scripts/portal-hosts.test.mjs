// node --test scripts/portal-hosts.test.mjs (run by make web-check)
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { embedded } from "./web-sri.mjs";
import { CLIENT_ID_LINE, PRODUCTION, checkHosts, parse, retarget, retargetEdge, setClientId } from "./portal-hosts.mjs";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..");
const web = join(repo, "web");

// Made-up hosts: the real staging names live in the staging Pages project's
// build command, not here.
const STAGING = Object.freeze({ portal: "portal-x.basaltvault.app", connect: "connect-x.example.test", relay: "relay-x.example.test", console: "console-x.example.test" });

function tmp(t) {
  const d = mkdtempSync(join(tmpdir(), "portal-hosts-"));
  t.after(() => rmSync(d, { recursive: true, force: true }));
  return d;
}

// build runs make portal-build into a temp dir, then, when hosts are given,
// scripts/portal-hosts.mjs on it as the staging Pages build does, with
// --edge on a temp copy of the edge function. It returns the dir. env is
// added to a copy of the environment.
function build(t, hosts = {}, env = {}) {
  const out = join(tmp(t), "portal");
  const e = { ...process.env, ...env };
  const r = spawnSync("make", ["-s", "-C", repo, "portal-build", `PORTAL_DIR=${out}`], { encoding: "utf8", env: e });
  assert.equal(r.status, 0, r.stderr);
  const args = Object.entries(hosts).flatMap(([k, v]) => [`--${k}`, v]);
  if (args.length > 0) {
    const edge = join(tmp(t), "portal.js");
    cpSync(join(web, "edge", "portal.js"), edge);
    const n = spawnSync("node", [join(repo, "scripts", "portal-hosts.mjs"), out, ...args, "--edge", edge], { encoding: "utf8" });
    assert.equal(n.status, 0, n.stderr);
  }
  return out;
}

function tree(dir) {
  const out = new Map();
  const walk = (d) => {
    for (const f of readdirSync(d)) {
      const p = join(d, f);
      if (statSync(p).isDirectory()) walk(p);
      else out.set(relative(dir, p).split(sep).join("/"), readFileSync(p));
    }
  };
  walk(dir);
  return out;
}

// With no host given, the build is today's portal: every served file is
// web/'s, the embedded ones match the committed manifest (web/portal.sha256,
// what engines check the portal against), and the hosts are the production
// ones, written out here rather than read from the script.
test("TestAProductionBuildIsUnchanged", (t) => {
  const dist = tree(build(t));
  for (const [f, b] of dist) assert.ok(b.equals(readFileSync(join(web, f))), `${f} differs from web/`);
  const manifest = new Map(readFileSync(join(web, "portal.sha256"), "utf8").trimEnd().split("\n").map((l) => l.split("  ").reverse()));
  assert.equal(manifest.size, embedded(web).size);
  for (const [f, sum] of manifest) assert.equal(createHash("sha256").update(dist.get(f)).digest("hex"), sum, f);
  const text = (f) => dist.get(f).toString("utf8");
  assert.match(text("lib/codec.js"), /export const PORTAL = "https:\/\/portal\.basaltvault\.app";/);
  assert.match(text("lib/connect.js"), /export const CONNECT_SERVICE = "https:\/\/connect\.basaltvault\.app";/);
  assert.match(text("lib/relay.js"), /export const RELAY_ORIGIN = "wss:\/\/relay\.basaltvault\.app";/);
  assert.match(text("lib/account.js"), /export const CONSOLE_API = "https:\/\/console-api\.basaltvault\.app";/);
  assert.match(text("_headers"), /connect-src wss:\/\/relay\.basaltvault\.app https:\/\/console-api\.basaltvault\.app;/);
  assert.match(text("connect/index.html"), /connect-src https:\/\/connect\.basaltvault\.app;/);
});

// A staging build changes the listed hosts and the pages' integrity hashes,
// nothing else: put the production hosts back and recompute the hashes, and
// it is the production build byte for byte. No production host is left.
test("TestStagingConfigurationChangesOnlyTheListedValues", (t) => {
  const prodDir = build(t);
  const stgDir = build(t, STAGING);
  const prod = tree(prodDir);
  const stg = tree(stgDir);
  assert.deepEqual([...stg.keys()].sort(), [...prod.keys()].sort());
  for (const [f, b] of stg) {
    for (const host of Object.values(PRODUCTION)) assert.ok(!b.includes(host), `${f} still names ${host}`);
  }
  const codec = stg.get("lib/codec.js").toString("utf8");
  assert.match(codec, /export const PORTAL = "https:\/\/portal-x\.basaltvault\.app";/);
  assert.match(codec, /export const PROD_RP_ID = "basaltvault\.app";/);
  assert.match(stg.get("connect/index.html").toString("utf8"), /connect-src https:\/\/connect-x\.example\.test;/);
  assert.match(stg.get("lib/account.js").toString("utf8"), /export const CONSOLE_API = "https:\/\/console-x\.example\.test";/);
  assert.match(stg.get("register/index.html").toString("utf8"), /connect-src 'self' https:\/\/console-x\.example\.test;/);

  retarget(stgDir, embedded(web), STAGING, PRODUCTION);
  const back = tree(stgDir);
  for (const [f, b] of prod) assert.ok(b.equals(back.get(f)), `${f} differs from the production build`);
});

// Each host is optional; one given changes only its own files.
test("one host changes only its own files", (t) => {
  const prod = tree(build(t));
  const stg = tree(build(t, { connect: STAGING.connect }));
  const changed = [...stg].filter(([f, b]) => !b.equals(prod.get(f))).map(([f]) => f).sort();
  assert.deepEqual(changed, ["connect/index.html", "lib/connect.js"].concat(
    // Every page that loads connect.js carries its hash.
    [...prod.keys()].filter((f) => /^[^/]+\/index\.html$/.test(f) && f !== "connect/index.html" && prod.get(f).includes("lib/connect.js"))).sort());
});

test("the edge function's policy follows the connect, relay and console hosts", (t) => {
  const d = tmp(t);
  const file = join(d, "portal.js");
  cpSync(join(web, "edge", "portal.js"), file);
  retargetEdge(file, PRODUCTION, STAGING);
  const text = readFileSync(file, "utf8");
  assert.match(text, /export const CONNECT_CSP = "default-src 'self'; connect-src https:\/\/connect-x\.example\.test;/);
  assert.match(text, /export const DEFAULT_CSP = "default-src 'self'; connect-src wss:\/\/relay-x\.example\.test https:\/\/console-x\.example\.test;/);
  assert.ok(!text.includes("basaltvault.app"));
});

// A file that names a host more or fewer times than listed stops the build:
// a new occurrence is added to the list on purpose.
test("an unexpected count is refused", (t) => {
  const d = join(tmp(t), "portal");
  cpSync(build(t), d, { recursive: true });
  assert.throws(() => retarget(d, embedded(web), { ...PRODUCTION, connect: "nowhere.example.test" }, { connect: STAGING.connect }), /names nowhere\.example\.test 0 times, want 1/);
});

test("hosts are checked", () => {
  for (const to of [
    { portal: "portal-x.example.test" },
    { portal: "basaltvault.app" },
    { portal: "portal-x.basaltvault.app.evil.test" },
    { connect: "https://connect-x.example.test" },
    { connect: "Connect.example.test" },
    { connect: "connect-x.example.test/path" },
    { relay: "relay x.example.test" },
    { relay: "" },
    { other: "x.example.test" },
  ]) assert.throws(() => checkHosts(to), undefined, JSON.stringify(to));
  checkHosts(STAGING);
});

// make portal-build reads no host at all: not from the environment, and not
// from MAKEFLAGS, which GNU make treats as command-line variables. A variable
// on a Pages project cannot retarget the production build.
test("hosts in the environment or MAKEFLAGS leave the production build unchanged", (t) => {
  const prod = tree(build(t));
  const hosts = `PORTAL_HOST=${STAGING.portal} CONNECT_HOST=${STAGING.connect} RELAY_HOST=${STAGING.relay} PORTAL_EDGE=1`;
  const vars = { PORTAL_HOST: STAGING.portal, CONNECT_HOST: STAGING.connect, RELAY_HOST: STAGING.relay, PORTAL_EDGE: "1" };
  const edge = readFileSync(join(web, "edge", "portal.js"));
  for (const env of [{ MAKEFLAGS: hosts }, { MAKEFLAGS: `s ${hosts}` }, vars]) {
    const got = tree(build(t, {}, env));
    assert.deepEqual([...got.keys()].sort(), [...prod.keys()].sort(), JSON.stringify(env));
    for (const [f, b] of prod) assert.ok(b.equals(got.get(f)), `${f} differs with ${JSON.stringify(env)}`);
    assert.ok(readFileSync(join(web, "edge", "portal.js")).equals(edge), "web/edge/portal.js was written");
  }
});

// Every integrity attribute of a staging page is the hash of the file it
// names, in the staging output.
test("staging integrity attributes match the staging files", (t) => {
  const dir = build(t, STAGING);
  const files = tree(dir);
  let n = 0;
  for (const [f, b] of files) {
    if (!/^[^/]+\/index\.html$/.test(f)) continue;
    for (const m of b.toString("utf8").matchAll(/(?:src|href)="([^"]+)" integrity="(sha384-[^"]+)"/g)) {
      const target = join(dir, dirname(f), m[1]);
      const want = "sha384-" + createHash("sha384").update(readFileSync(target)).digest("base64");
      assert.equal(m[2], want, `${f}: ${m[1]}`);
      n++;
    }
  }
  assert.ok(n > 0, "no integrity attribute found");
  // connect.js changed, so a page that loads it carries a new hash.
  const prod = tree(build(t));
  assert.ok(!files.get("connect/index.html").equals(prod.get("connect/index.html")));
});

test("--connect, --relay and --console need --edge", () => {
  for (const argv of [["d", "--connect", STAGING.connect], ["d", "--relay", STAGING.relay], ["d", "--console", STAGING.console], ["d", "--portal", STAGING.portal, "--connect", STAGING.connect]]) {
    assert.throws(() => parse(argv), /need --edge/, argv.join(" "));
  }
  parse(["d", "--portal", STAGING.portal]);
  parse(["d", "--connect", STAGING.connect, "--edge", "e.js"]);
});

const CLIENT = "602419220782-ionbc3g4nbie48l0fsukob488ll7mnms.apps.googleusercontent.com";

function run(dir, ...args) {
  return spawnSync("node", [join(repo, "scripts", "portal-hosts.mjs"), dir, ...args], { encoding: "utf8" });
}

test("the Google client id is set and the integrity hashes still match", (t) => {
  const prod = tree(build(t));
  const dir = build(t);
  const r = run(dir, "--google-client-id", CLIENT);
  assert.equal(r.status, 0, r.stderr);
  const files = tree(dir);
  const connect = files.get("lib/connect.js").toString("utf8");
  assert.ok(connect.includes(`export const GOOGLE_CLIENT_ID = "${CLIENT}";`));
  assert.equal(connect, prod.get("lib/connect.js").toString("utf8").replace(CLIENT_ID_LINE, `export const GOOGLE_CLIENT_ID = "${CLIENT}";`));
  let n = 0;
  for (const [f, b] of files) {
    if (!/^[^/]+\/index\.html$/.test(f)) continue;
    for (const m of b.toString("utf8").matchAll(/(?:src|href)="([^"]+)" integrity="(sha384-[^"]+)"/g)) {
      const want = "sha384-" + createHash("sha384").update(files.get(join(dirname(f), m[1]).split(sep).join("/"))).digest("base64");
      assert.equal(m[2], want, `${f}: ${m[1]}`);
      n++;
    }
  }
  assert.ok(n > 0);
  assert.ok(!files.get("connect/index.html").equals(prod.get("connect/index.html")));
  assert.ok(readFileSync(join(web, "lib", "connect.js"), "utf8").includes(CLIENT_ID_LINE), "web/ was written");
});

test("the client id combines with hosts", (t) => {
  const dir = build(t, STAGING);
  const r = run(dir, "--google-client-id", CLIENT);
  assert.equal(r.status, 0, r.stderr);
  assert.ok(tree(dir).get("lib/connect.js").toString("utf8").includes(CLIENT));
});

test("a bad client id is refused", (t) => {
  for (const id of ["", "x", "602419220782.apps.googleusercontent.com", "1-A.apps.googleusercontent.com", `${CLIENT}.evil.test`, `"${CLIENT}`, `${CLIENT}\n`, "1-a.apps.googleusercontent.com/x"]) {
    assert.throws(() => parse(["d", "--google-client-id", id]), /not a Google client id/, JSON.stringify(id));
  }
  assert.throws(() => parse(["d", "--google-client-id", CLIENT, "--google-client-id", CLIENT]), /repeated/);
  assert.equal(parse(["d", "--google-client-id", CLIENT]).googleClientId, CLIENT);
  const dir = build(t);
  const r = run(dir, "--google-client-id", "nope");
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /not a Google client id/);
  assert.ok(tree(dir).get("lib/connect.js").toString("utf8").includes(CLIENT_ID_LINE));
});

test("a missing or repeated client id line is refused", (t) => {
  const dir = build(t);
  assert.equal(run(dir, "--google-client-id", CLIENT).status, 0);
  const again = run(dir, "--google-client-id", CLIENT);
  assert.notEqual(again.status, 0);
  assert.match(again.stderr, /lib\/connect\.js: names .* 0 times, want 1/);
  const twice = build(t);
  const p = join(twice, "lib", "connect.js");
  const text = readFileSync(p, "utf8");
  writeFileSync(p, text + "\n" + CLIENT_ID_LINE + "\n");
  assert.throws(() => setClientId(twice, embedded(web), CLIENT), /names .* 2 times, want 1/);
});
