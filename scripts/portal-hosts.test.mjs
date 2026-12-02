// node --test scripts/portal-hosts.test.mjs (run by make web-check)
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { embedded } from "./web-sri.mjs";
import { PRODUCTION, checkHosts, retarget, retargetEdge } from "./portal-hosts.mjs";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..");
const web = join(repo, "web");

// Made-up hosts: the real staging names live in the staging Pages project's
// build command, not here.
const STAGING = Object.freeze({ portal: "portal-x.basaltvault.app", connect: "connect-x.example.test", relay: "relay-x.example.test" });

function tmp(t) {
  const d = mkdtempSync(join(tmpdir(), "portal-hosts-"));
  t.after(() => rmSync(d, { recursive: true, force: true }));
  return d;
}

// build runs make portal-build into a temp dir with the given make
// arguments, and returns the dir.
function build(t, ...args) {
  const out = join(tmp(t), "portal");
  const env = { ...process.env };
  for (const k of ["PORTAL_HOST", "CONNECT_HOST", "RELAY_HOST", "PORTAL_EDGE"]) delete env[k];
  const r = spawnSync("make", ["-s", "-C", repo, "portal-build", `PORTAL_DIR=${out}`, ...args], { encoding: "utf8", env });
  assert.equal(r.status, 0, r.stderr);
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
  assert.match(text("_headers"), /connect-src wss:\/\/relay\.basaltvault\.app;/);
  assert.match(text("connect/index.html"), /connect-src https:\/\/connect\.basaltvault\.app;/);
});

// A staging build changes the listed hosts and the pages' integrity hashes,
// nothing else: put the production hosts back and recompute the hashes, and
// it is the production build byte for byte. No production host is left.
test("TestStagingConfigurationChangesOnlyTheListedValues", (t) => {
  const prodDir = build(t);
  const stgDir = build(t, `PORTAL_HOST=${STAGING.portal}`, `CONNECT_HOST=${STAGING.connect}`, `RELAY_HOST=${STAGING.relay}`);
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

  retarget(stgDir, embedded(web), STAGING, PRODUCTION);
  const back = tree(stgDir);
  for (const [f, b] of prod) assert.ok(b.equals(back.get(f)), `${f} differs from the production build`);
});

// Each host is optional; one given changes only its own files.
test("one host changes only its own files", (t) => {
  const prod = tree(build(t));
  const stg = tree(build(t, `CONNECT_HOST=${STAGING.connect}`));
  const changed = [...stg].filter(([f, b]) => !b.equals(prod.get(f))).map(([f]) => f).sort();
  assert.deepEqual(changed, ["connect/index.html", "lib/connect.js"].concat(
    // Every page that loads connect.js carries its hash.
    [...prod.keys()].filter((f) => /^[^/]+\/index\.html$/.test(f) && f !== "connect/index.html" && prod.get(f).includes("lib/connect.js"))).sort());
});

test("the edge function's policy follows the connect and relay hosts", (t) => {
  const d = tmp(t);
  const file = join(d, "portal.js");
  cpSync(join(web, "edge", "portal.js"), file);
  retargetEdge(file, PRODUCTION, STAGING);
  const text = readFileSync(file, "utf8");
  assert.match(text, /export const CONNECT_CSP = "default-src 'self'; connect-src https:\/\/connect-x\.example\.test;/);
  assert.match(text, /export const DEFAULT_CSP = "default-src 'self'; connect-src wss:\/\/relay-x\.example\.test;/);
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

test("a host from the environment is refused", () => {
  const r = spawnSync("make", ["-s", "-C", repo, "portal-build", `PORTAL_DIR=${join(tmpdir(), "portal-hosts-env-never-built")}`], { encoding: "utf8", env: { ...process.env, CONNECT_HOST: STAGING.connect } });
  assert.notEqual(r.status, 0);
  assert.match(r.stderr, /CONNECT_HOST is read from the make command line only/);
});
