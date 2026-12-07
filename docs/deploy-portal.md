# Deploy the portal on Cloudflare Pages

The portal is the static copy of the approval, revert, plugin approval, passkey and connect pages (`web/`) served at `https://portal.basaltvault.app`. Its only server code is one small edge function that gives the connect page its policy (below). There is no database and no accounts. A passkey made on the portal belongs to the `basaltvault.app` relying party, so the host has to be locked down: whoever can change these files can change what a person signs.

The pages run only at `https://portal.basaltvault.app` (`PORTAL` in `web/lib/codec.js`) or `http://localhost:<port>`, and refuse any other origin before they touch a passkey.

## What gets served

- `make portal-build` copies only the served files into `dist/portal`: `approve/`, `revert/`, `plugin/`, `register/`, `passkeys/`, `connect/` (each `index.html`), the home page `index.html` and the not-found page `404.html`, `lib/*.js` (no `*.test.mjs`), `style.css`, `_headers`, `_redirects` and `_routes.json`. These are the files the engine embeds (`web/embed.go`); `embed.go`, `embed_test.go` and the tests are not published. Cloudflare serves `dist/portal`, not `web/`.
- Every script is pinned with subresource integrity. Each page lists its entry `<script type="module">` and one `<link rel="modulepreload">` per module it imports (directly or not), all with a `sha384` `integrity` hash, between `sri:begin` and `sri:end` comments, preloads first. The preload links are what make the browser check imported modules; an import map would need an inline script, which the CSP forbids. After editing `web/lib/*.js`, run `make web-sri` to refresh the hashes; `make web-check` and `go test ./web` fail on a missing or stale hash, and on any script, preload or stylesheet link, inside the generated block or not, that names a file the engine does not embed or is not in the exact form `make web-sri` writes. A page must be plain UTF-8 with one `<meta charset="utf-8">` and no byte-order mark, so the browser reads the same tags the checks do, and its `<head>` may hold only the fixed meta, title and stylesheet lines plus one generated block (no script, link, meta, iframe, frame, object or embed tag after `</head>`), so the block cannot be hidden in a `<template>`, `<noscript>` or attribute value while a bare script runs. Each page must carry the fixed meta CSP line, starting `default-src 'none'`, before the block: the portal's `_headers` CSP (`controlplane.PortalCSP`) names only the Vault in `connect-src` and leaves every other directive to fall back to `default-src 'self'`, so that line is what keeps an `<iframe srcdoc>` or an object from loading markup no hash covers. It does not stop a module from starting a worker or adding a script element: `script-src 'self'` admits any same-origin script without integrity. The checks also refuse a module that loads code they cannot pin: an `import()` call, a static import or `export ... from` that does not start a line, `import.meta` or the word `import` anywhere else (comments and strings included, since a `//` line can end a string and go on as code), a block comment, and any `"script"` string, `createElementNS`, worker, worklet, `importScripts`, iframe, `srcdoc`, object or embed. These module checks are a text scan, not a parser: they catch a mistake or a plain load, not one deliberately spelled to evade them (`"scr" + "ipt"`), and for script elements and workers nothing else backs them.
- A browser test shows the hashes are enforced: `go test -run TestPortalSRIBlocksScriptInBrowser -v ./web` serves the approve page with the engine's headers to a headless Chromium and checks that the page's script runs when every hash matches, and that nothing runs, with the browser reporting the file blocked for its integrity, when an imported module or the entry script is swapped behind an unchanged page or the page carries a wrong hash. It needs a headless Chromium: it uses `BASALT_TEST_BROWSER`, then Playwright's cache (`npx playwright install chromium-headless-shell`), then `google-chrome`, `google-chrome-stable`, `chromium` or `chromium-browser` on the `PATH`, then Chrome or Chromium in `/Applications`. Without one it skips on a workstation and fails on CI (`CI=true`); `BASALT_TEST_BROWSER=none` always skips it. A hung browser is killed with its whole process group after 30 seconds and started once more.
- What SRI does not do: the hashes live in the HTML pages, so they protect the scripts only against a change to the scripts alone (a tampered cache, or a script file changed on its own). Whoever can change a page can change its hashes or its script tags too, and SRI then checks the attacker's scripts. The pages themselves are protected by the account lock-down below and checked by `make portal-verify` against the copies in the binary, not by SRI.
- `web/_redirects` rewrites (status 200) the engine's page paths to the page files: `/approvals/<id>` to `approve/`, `/reverts/<id>` to `revert/`, `/plugins/<id>` to `plugin/`, `/passkeys/register` to `register/`, and the portal's own connect page, `/connect`, to `connect/` (the engine embeds that page, so `make portal-verify` checks it, but never serves it). The pages load their scripts with `../lib/...`, which resolves to `/lib/...` from those paths. A test (`go test ./internal/platform/pageserver`) fails if the rules drift from the routes the engine serves. The home page `index.html` is served at `/`, and Cloudflare Pages serves `404.html`, with status 404, at any path it has no file for. Both must ship: with `index.html` and no `404.html`, Pages treats the project as a single-page app and answers every unknown path with the home page and status 200. Both are static (no script); `404.html` loads `/style.css` by its absolute path, since it is served at paths of any depth. The engine embeds them for `make portal-verify` and never serves them.
- `web/_headers` sets the same headers the engine's own pages send (`internal/lib/httpsec`), with the portal's own CSP (`controlplane.PortalCSP`): `Content-Security-Policy: default-src 'self'; connect-src wss://relay.basaltvault.app; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`. Its one `connect-src` is the Vault, which carries a short link's session to the engine; nothing else, not even the portal's own origin (the connect page gets its own policy from the edge function, below). The approval and revert pages' meta CSP adds the same source to `'self'` (the engine serves the same files on loopback). The other headers: `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `Cross-Origin-Opener-Policy: same-origin`, and `.js` as `text/javascript`. On top it sets `Strict-Transport-Security: max-age=31536000; includeSubDomains` (portal only; the engine serves plain http). It is sent by `portal.basaltvault.app`, so `includeSubDomains` covers only that host's subdomains, never the rest of `basaltvault.app`. There is no `preload`.
- The policy allows scripts, styles and `fetch` from the page's own origin only. The pages have no inline scripts, inline styles or event handlers, and a test (`go test ./internal/lib/httpsec`) fails if one is added or if `_headers` drifts from the engine's headers.
- `same-origin` COOP is safe here: the pages open no other windows, and the passkey calls (`navigator.credentials`) are same-origin WebAuthn in the page itself.

## The edge function: the connect page's policy

`functions/_middleware.js` (Cloudflare Pages Functions; the logic and its tests are in `web/edge/portal.js`) runs only for the connect page, `/connect` and `/connect/` (`web/_routes.json`). It gives that page one fixed policy for everyone: the default with `connect-src https://connect.basaltvault.app`, the connect service, and `Cache-Control: no-store`. `make portal-verify` expects exactly that header there. Every other page is served by the static host with `_headers` as it is.

The function needs no bindings, environment variables or secrets. Cloudflare builds `functions/` from the repository root with the rest of the project; nothing else changes in the steps below.

## 1. Lock down the accounts first

Do this before creating the project.

1. Turn on 2FA (a hardware key or authenticator app, not SMS) on the **Cloudflare** account that will own the project and the domain.
2. Turn on 2FA on the **GitHub** account(s) with write access to this repository, and on the GitHub organization (require 2FA for members).
3. Add a branch protection rule (or ruleset) for `master`: pull request required, no force pushes, no deletions, applies to admins.
4. Keep the number of people who can change DNS or the Pages project to the minimum, each with 2FA.

## 2. Create the Pages project

In the Cloudflare dashboard: Workers & Pages, Create, Pages, Connect to Git.

1. Install the Cloudflare Pages GitHub app on `BasaltDBHq/BasaltDB` **only** (choose "Only select repositories", never "All repositories"), and pick that repository.
2. Project name: `basalt-portal` (any name works; it only decides the `*.pages.dev` address).
3. Production branch: `portal-release` (see [Which branch production serves](#which-branch-production-serves)).
4. Framework preset: None. Build command: `make portal-build`. Build output directory: `dist/portal`.
5. Save and deploy.

Then in the project settings, Builds and deployments:

- Turn **off** preview deployments for non-production branches (set "Branch control" to None for preview), so only the production branch ever builds.
- Do not add environment variables or secrets. Nothing needs them.

## 3. Custom domain

1. Project, Custom domains, Set up a custom domain: `portal.basaltvault.app`.
2. Let Cloudflare create the CNAME to `<project>.pages.dev` (the `basaltvault.app` zone has to be on this Cloudflare account).
3. Wait until the domain shows Active and the certificate is issued.
4. Do not add a second custom domain. The engine accepts one portal origin only.

## 4. Lock the DNS

- Enable DNSSEC for the `basaltvault.app` zone and add the DS record at the registrar.
- Turn on the registrar lock (transfer lock) for the domain, with 2FA on the registrar account.
- Add a CAA record so only the certificate authorities you use can issue for `basaltvault.app`.
- If the plan has it, restrict who can edit the zone (Cloudflare account members, roles least privilege).
- Do not leave dangling records pointing at services you no longer use.

## 5. Ignore `*.pages.dev`

Cloudflare also serves the project at `<project>.pages.dev`, plus a URL per deployment. Those are **not page origins**. A passkey made there would not belong to `basaltvault.app`, and the compiled-in origin list refuses them: the pages will not run there, and the engine and the CLI refuse a `*.pages.dev` `pagesUrl`. Never put one in a link, a doc or a chat message. Optionally add a Cloudflare redirect rule from the `*.pages.dev` host to `https://portal.basaltvault.app`.

## 6. Verify

Use a real approval path (any UUID: the rewrite serves the page, which then reads its request from the engine). A 404 here means `_redirects` was not published. Links never end in a slash (`/approvals/<id>/` is not a route): on Pages such a path is not rewritten to a page, and the relative `../lib/` paths would break, so do not hand-write one. Pages `_redirects` cannot return a 404 rule to block it.

```sh
ID=0199c0de-0000-7000-8000-000000000000
[ "$(curl -s -o /dev/null -w '%{http_code}' "https://portal.basaltvault.app/approvals/$ID")" = 200 ] || { echo 'FAIL: /approvals/<id> is not 200'; exit 1; }
curl -sI "https://portal.basaltvault.app/approvals/$ID" | grep -iE 'content-security-policy|x-frame-options|referrer-policy|x-content-type-options|cross-origin-opener-policy|strict-transport-security'
curl -sI https://portal.basaltvault.app/lib/codec.js | grep -i content-type
curl -s -o /dev/null -w '%{http_code}\n' https://portal.basaltvault.app/lib/codec.test.mjs
```

Or let the binary check the files for you. `make portal-verify` (`go run ./scripts/portal-verify`) fetches every file embedded in the `basalt` binary (the pages, the home page at `/`, `lib/*.js`, `style.css`, the fonts) from `https://portal.basaltvault.app`, compares their bytes, checks that each response carries the portal's `Content-Security-Policy` (`controlplane.PortalCSP`: the engine's policy with `connect-src wss://relay.basaltvault.app`; the connect page its own, with the connect service) and that scripts are `text/javascript`, and fetches the routes people load (`/approvals/<id>`, `/reverts/<id>`, `/plugins/<id>`, `/passkeys/...`, the ones `_redirects` rewrites to the pages) and compares those too, checks that an unknown path gets the not-found page (`404.html`) with status 404, and flags a few paths the build never publishes (`embed.go`, the `*.test.mjs` files) if the host serves them. It prints one line per file (`OK`, `DIFFERS`, `MISSING`, `HEADER`, `UNEXPECTED`, `ERROR`) and exits `0` only when all is well; `--json` gives the same data. It needs no database and no engine, and with `--manifest FILE` it also checks the binary's pages against a release manifest (`web/portal.sha256` in the repository, a `sha256  path` list).

```sh
make portal-verify
```

What it cannot catch: a portal that serves the right files to most people and different ones to one person, or different ones to a command-line client than to a browser (it sees only what it is served to it), a host that serves extra files under names it does not probe (a static host has no listing), and a compromised `basalt` download, since it trusts the pages inside the binary. After editing anything under `web/`, run `make web-sri`: it refreshes the integrity hashes in the pages and the manifest, and `make web-check` fails when they are stale.

Expected: `200` on the first line, all six headers above, `content-type: text/javascript` on modules, and `404` for `codec.test.mjs`. Repeat for `/reverts/$ID` and `/passkeys/register`. Open `/passkeys/register` in a browser and confirm the console shows no CSP violations.

Then check the edge function: the connect page gets the connect service in `connect-src`, never cached.

```sh
curl -sI "https://portal.basaltvault.app/connect" | grep -iE 'content-security-policy|cache-control'
# connect-src https://connect.basaltvault.app; Cache-Control: no-store
```

## A staging portal

A staging copy of the portal is a second Pages project, set up and locked down as above, on its own host under `basaltvault.app` (the passkeys' relying party), that calls a staging connect service. Its build command builds the production portal, then points it at the staging hosts in a second, explicit step:

```sh
make portal-build && node scripts/portal-hosts.mjs dist/portal --portal <staging portal host> --connect <staging connect host> --console <staging console API host> --google-client-id <staging client id> --edge web/edge/portal.js
```

`--google-client-id <id>` sets the Google client id the connect page signs in with: `web/lib/connect.js` ships the production id, and the flag swaps it for the staging one. The id is `<digits>-<letters>.apps.googleusercontent.com`, is not a secret, and replaces the production `export const GOOGLE_CLIENT_ID = "<production id>";` line in `dist/portal/lib/connect.js` by exact string; the run fails when that line is not there exactly once. It may be the only flag. `--relay <host>` also moves the Vault (`wss://`) when there is a staging one. `--console <host>` moves the console API, which the approval, revert, plugin approval and passkey registration pages ask who is signed in (in `web/lib/account.js`, the four pages' meta policies, `_headers` and the edge function's default policy); without it a staging portal's pages ask the production console. Each host is optional, and `--edge` is required whenever `--connect`, `--relay` or `--console` is given. `scripts/portal-hosts.mjs` replaces each production host in the files of `dist/portal` that name it, by exact string, fails when a file names it more or fewer times than it lists, and recomputes the pages' integrity hashes in `dist/portal` (after the client id too). `--edge` rewrites `web/edge/portal.js` in the checkout, because Cloudflare builds the edge function from `functions/` in the checkout, not from `dist/portal`: use it only in the Pages build, never in a working copy. The script writes no other file under `web/`. `make portal-build` reads no host, from its command line, the environment or `MAKEFLAGS`, so a variable on the production project cannot change it: it always copies `web/` byte for byte, as `scripts/portal-hosts.test.mjs` checks.

The engine checks only the production portal (`make portal-verify`, the daily portal check), so a staging portal's pages differ from those in any released `basalt`.

## Keep Cloudflare Web Analytics off

Leave Web Analytics off on the Pages project and on the `basaltvault.app` zone. When it is on, Cloudflare adds a `<script ... src='https://static.cloudflareinsights.com/beacon.min.js'>` tag before `</body>` of every HTML page it serves. The live pages then no longer match the bytes built from this repository, `make portal-verify` reports `DIFFERS` on each of them, and every engine's daily portal check reports `PORTAL_MISMATCH`.

Check it after any change to the project or the zone:

```sh
curl -s https://portal.basaltvault.app/ | grep -c cloudflareinsights   # prints 0
make portal-verify
```

## Which branch production serves

The engine checks the portal against the pages it embeds (`web/`), so production must serve the pages of the newest **released** engine, never `master`. Production therefore builds the branch `portal-release`, not `master`.

- **What moves it.** The `portal-release` job of the [Release workflow](../.github/workflows/release.yml) runs on every stable tag (`v*` with no `-`, such as `v0.2.0-alpha`, not `v0.2.0-alpha-rc.3`), after the release job succeeds. It fails unless the tag's commit is on `master`, then pushes that commit to `portal-release` over SSH, fast-forward only. A non-fast-forward fails the job and is never forced. A release candidate never touches the branch. Cloudflare then deploys the new commit.
- **Who can write it.** A ruleset on `portal-release` allows no update, deletion or force push except from a deploy key or a repository admin. GitHub Actions cannot be a bypass actor, which is why the job pushes with a deploy key and not with `GITHUB_TOKEN`.
- **Deploy key setup** (once, by an admin):
  1. Generate a key pair with no passphrase: `ssh-keygen -t ed25519 -N '' -C portal-release -f portal-release-key`.
  2. Repository Settings, Deploy keys, Add deploy key: paste `portal-release-key.pub`, tick **Allow write access**.
  3. Repository Settings, Secrets and variables, Actions: add the secret `PORTAL_RELEASE_DEPLOY_KEY` with the contents of the private file `portal-release-key`.
  4. Delete both local files. Rotate by repeating the steps and removing the old deploy key.
- **Staging.** A second Pages project (staging) builds `master`, so a change is visible there before the release that ships it. Production never builds `master`.
- **Roll back.** An admin runs `git push origin <older stable tag>:refs/heads/portal-release`, which needs the ruleset bypass. Going back to an older commit is not a fast-forward, so git also needs `--force` for this one push. The next stable tag moves the branch forward again, because it is a descendant of the older tag.

After each stable tag, check that `portal-release` equals the tag (`git ls-remote origin refs/heads/portal-release "refs/tags/<tag>^{}"`) and that `make portal-verify` passes against production.

## Changing the portal

A change goes in by pull request to `master`, shows on staging, and reaches production with the next stable tag (above). To roll back, see the previous section (or promote an earlier deployment in the Cloudflare dashboard). If the account is ever in doubt, rotate the Cloudflare credentials, review the deployment history and the DNS records, and tell people to re-register their passkeys.
