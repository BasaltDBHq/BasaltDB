## Page links

Owner decisions, Decided Nov 12. Every link is built from one pages base URL (`pagesUrl` in `engine.json`; one Go constant `links.Portal` and one JS constant `PORTAL` for the portal): the engine's local pages `http://localhost:8787` by default until hosting exists, or the portal `https://portal.basaltvault.app`. Only the origins in [Page origins](#page-origins) are accepted. The paths are RESTful and the same on both:

| Page | Path |
|---|---|
| Approve a held write | `/approvals/<approvalId>` (long link: `#2.<request>` appended) |
| Sign a revert | `/reverts/<revertId>` (long link: `#2.<request>` appended) |
| Approve a plugin ([The plugin approval page](plugins-approval.md#the-plugin-approval-page)) | `/plugins/<approvalId>` (long link: `#2.<request>` appended) |
| Approve a held write: the landing address after the sign-in (planned, [The portal's account check](approvals.md#the-portals-account-check)) | `/approvals/`, with no id: the page takes its own path back from the tab's storage. Portal only |
| Sign a revert: the landing address after the sign-in (planned, [The portal's account check](approvals.md#the-portals-account-check)) | `/reverts/`, with no id: the page takes its own path back from the tab's storage. Portal only |
| Approve a plugin: the landing address after the sign-in (planned, [The portal's account check](approvals.md#the-portals-account-check)) | `/plugins/`, with no id: the page takes its own path back from the tab's storage. Portal only |
| Register a passkey | `/passkeys/register#1.<request>` |
| Run a setup code through the connect service (planned, [Connect](connect.md#the-connect-page)) | `/connect#<code>`, or `/connect` with a paste box. Portal only: the local pages have no such page |
| A run (reserved, later) | `/runs/<runId>` |


### Page origins

Chat-only operator CO-8. The origins a link may point at, and that the engine and the CLI accept for passkeys, are a closed list compiled into the binary (Go: the control plane profile in `internal/core/controlplane`, read by `links.Portal` and the checks of `internal/config`; JS: `relyingParty` in `web/lib/codec.js`):

- `https://portal.basaltvault.app`, always (RP ID `basaltvault.app`).
- `http://localhost:<port>` (the host is `localhost` exactly: a passkey's origin, and so the page a link opens, is `localhost` only, RP ID `localhost`, so a `pagesUrl`, `approvalPage` or `--pages-url` on `127.0.0.1`, `[::1]` or another spelling is refused, not rewritten, with `the local pages run only at localhost; use http://localhost:<port>`), only when `operatedBy` is `PERSON`: the engine runs on the person's own machine, so the loopback page is theirs.

The hosts named here and in [Database relay](database-relay.md#database-relay) and [Configuration and status](vault-channel.md#configuration-and-status) (the portal, the connect service and its audience, the relays, the passkey RP ID, the Vault and the portal's content security policies) are one control plane profile, chosen when the binary is built. No setting, flag or environment variable changes the profile at run time; the only run-time overrides are the existing development ones, `vaultUrl` and `relayUrl` in `engine.json`, which accept only a `ws://` URL on a loopback address. A release is built with no build tag and trusts the production hosts above; the release workflow refuses a binary built with any tag. A build with `-tags staging` or `-tags local` trusts that profile's hosts instead and is for development only.

Neither `engine.json`, a flag, nor the bot can add an origin. `*.pages.dev` (Cloudflare's preview and branch URLs, which serve the same files but whose passkeys would not belong to `basaltvault.app`) and every other host are refused in both modes. Where the list is checked:

- **`pagesUrl`**, when `engine.json` is loaded: an origin not in the list is refused, naming the setting and saying `use https://portal.basaltvault.app or a local http://localhost:<port>`. With `"operatedBy": "AGENT"`, a local `pagesUrl` (also the default `http://localhost:8787` when `pagesUrl` is absent) is refused with `pagesUrl <value>: an agent-operated engine uses the portal's pages (https://portal.basaltvault.app); local pages would be on the agent's machine`, unless `devLocalPages` is `true`.
- **`--pages-url`** (`basalt service install`, removed with that command): an origin not in the list is a usage error (exit `2`). `basalt init` has no origin flag: the setup page is served from the engine or the portal.
- **The pages** (`web/lib/codec.js`) run only at `https://portal.basaltvault.app` (no port) or `http://localhost:<port>`, and refuse anything else (`this page only runs at https://portal.basaltvault.app or http://localhost:<port>`) before they touch a passkey.

**`devLocalPages`** (development only, design section 5.2). The config key `"devLocalPages": true` lets the owner test `AGENT` mode against loopback pages on their own laptop. `basalt init` has no flag for it (`--dev-local-pages` and `--passkey-origin` are removed, [Removed](cli.md#removed)); only `basalt service install --dev-local-pages` writes it, until that command goes. A config with `devLocalPages` set is refused when it is loaded if `operatedBy` is not `AGENT`, if `pagesUrl` is not local, or if `pagesAddr` is `"off"`: the exception holds only while the engine serves the pages on a loopback address. While it is set, the warning `DEV_LOCAL_PAGES: these pages are on the agent's machine; never use this with a bot you do not control` is carried:

- by every `personMessage` the engine returns to the agent (tool errors, results, warnings and `status` problems, the `DEV_LOCAL_PAGES` problem's own included, once) as its first line, followed by an empty line, and not counted in its 500 characters, so every link the agent hands over comes with it;
- by the `status` tool as the problem `DEV_LOCAL_PAGES` (`WARNING`, [Next steps](next-steps.md#next-steps)). Its steps are the person's choice on the engine's machine even though `operatedBy` is `AGENT`: the exception exists only on the owner's own laptop, so the [agent-operated variants](next-steps.md#next-steps-on-an-agent-operated-engine) do not apply to it;
- in the engine's log (level `WARN`) when it starts.
