// Points a portal build at other hosts, for a staging copy of the portal
// (docs/deploy-portal.md, A staging portal). make portal-build never runs it
// and reads no host: it always copies web/ byte for byte. The staging Pages
// build runs this script as its own second step, with the hosts as arguments:
//
//   node scripts/portal-hosts.mjs <distdir> [--portal HOST] [--connect HOST] [--relay HOST] [--edge FILE]
//
// Each host replaces one production host in the files that name it, by exact
// string, and the run fails unless every file names it exactly as often as
// listed below: a new occurrence in web/ has to be added here on purpose.
// The integrity hashes of the pages are then recomputed in <distdir>. The
// served files of web/, which the engine embeds and checks the production
// portal against, are never written. --edge rewrites the edge function's
// module (web/edge/portal.js), which Cloudflare builds from the checkout
// rather than from <distdir>; it is required whenever --connect or --relay
// is given, so the edge policy never keeps production's hosts. Pass it only
// in a throwaway checkout, such as the staging Pages build.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, normalize, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { embedded, rewrite } from "./web-sri.mjs";

// The production hosts, and how often each served file names them.
export const PRODUCTION = Object.freeze({
  portal: "portal.basaltvault.app",
  connect: "connect.basaltvault.app",
  relay: "relay.basaltvault.app",
});
export const COUNTS = Object.freeze({
  portal: { "lib/codec.js": 1, "lib/connect.js": 1, "connect/index.html": 1, _headers: 1 },
  connect: { "lib/connect.js": 1, "connect/index.html": 1 },
  relay: { "lib/plugin.js": 1, "lib/relay.js": 3, "approve/index.html": 1, "plugin/index.html": 1, "revert/index.html": 1, _headers: 2 },
});
// The edge function's module: the connect page's policy and the default one.
export const EDGE_COUNTS = Object.freeze({ connect: 2, relay: 1 });

// The portal's passkeys belong to the relying party basaltvault.app, which a
// page can use only from that name or below it.
const RP_ID = "basaltvault.app";
const HOST = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

// checkHosts refuses a host that is not a lower-case DNS name, and a portal
// host outside basaltvault.app.
export function checkHosts(to) {
  for (const [k, v] of Object.entries(to)) {
    if (!(k in PRODUCTION)) throw new Error(`unknown host ${k}`);
    if (!HOST.test(v)) throw new Error(`--${k} ${JSON.stringify(v)} is not a lower-case host name`);
  }
  if (to.portal !== undefined && !to.portal.endsWith("." + RP_ID)) {
    throw new Error(`--portal must be a host under ${RP_ID}, the passkeys' relying party`);
  }
}

function replaceCounted(text, from, to, want, where) {
  const got = text.split(from).length - 1;
  if (got !== want) throw new Error(`${where}: names ${from} ${got} times, want ${want}`);
  return text.split(from).join(to);
}

// retarget replaces the hosts of from with those of to (each keyed portal,
// connect, relay) in the served files under dir, then recomputes the pages'
// integrity hashes there. files is the embedded file list (web/embed.go).
export function retarget(dir, files, from, to) {
  for (const [k, host] of Object.entries(to)) {
    for (const [file, n] of Object.entries(COUNTS[k])) {
      const p = join(dir, file);
      writeFileSync(p, replaceCounted(readFileSync(p, "utf8"), from[k], host, n, file));
    }
  }
  for (const f of [...files].filter((f) => /^[^/]+\/index\.html$/.test(f)).sort()) {
    const p = join(dir, f);
    writeFileSync(p, rewrite(dir, files, p));
  }
}

// retargetEdge does the same to the edge function's module.
export function retargetEdge(file, from, to) {
  let text = readFileSync(file, "utf8");
  for (const [k, n] of Object.entries(EDGE_COUNTS)) {
    if (to[k] !== undefined) text = replaceCounted(text, from[k], to[k], n, file);
  }
  writeFileSync(file, text);
}

export function parse(argv) {
  const [dir, ...rest] = argv;
  if (!dir || dir.startsWith("--")) throw new Error("usage: portal-hosts.mjs <distdir> [--portal HOST] [--connect HOST] [--relay HOST] [--edge FILE]");
  const to = {};
  let edge;
  for (let i = 0; i < rest.length; i += 2) {
    const flag = rest[i];
    const v = rest[i + 1];
    if (v === undefined) throw new Error(`${flag} needs a value`);
    if (flag === "--edge") edge = v;
    else if (/^--(portal|connect|relay)$/.test(flag) && !(flag.slice(2) in to)) to[flag.slice(2)] = v;
    else throw new Error(`unknown or repeated flag ${flag}`);
  }
  if (Object.keys(to).length === 0) throw new Error("no host given: a production build does not run this script");
  if ((to.connect !== undefined || to.relay !== undefined) && edge === undefined) {
    throw new Error("--connect and --relay need --edge: the edge function's policy names those hosts too");
  }
  checkHosts(to);
  return { dir: resolve(dir), to, edge };
}

if (process.argv[1] && normalize(resolve(process.argv[1])) === fileURLToPath(import.meta.url)) {
  try {
    const { dir, to, edge } = parse(process.argv.slice(2));
    const web = join(dirname(fileURLToPath(import.meta.url)), "..", "web");
    retarget(dir, embedded(web), PRODUCTION, to);
    if (edge) retargetEdge(resolve(edge), PRODUCTION, to);
    console.log(`portal-hosts: ${dir} points at ${Object.entries(to).map(([k, v]) => `${k}=${v}`).join(", ")}${edge ? `; rewrote ${edge}` : ""}`);
  } catch (e) {
    console.error(`portal-hosts: ${e.message}`);
    process.exit(1);
  }
}
