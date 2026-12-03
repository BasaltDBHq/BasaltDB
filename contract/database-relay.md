## Database relay

Planned. A bot's computer that reaches the web but not a database (its network answers every host with a fake address and carries only HTTPS) cannot run the engine's direct Postgres connection. For that case only, the engine sends the person's Postgres connection through the **database relay**, a hosted service. The relay carries bytes and cannot read or change them: the engine's TLS session to the database runs inside the tunnel, end to end, with a verified certificate. This section is everything the engine sends to the relay and checks about it. The relay's internals (hosting, storage, the numbers it applies beyond the limits below) are not part of the contract, and neither is how the connect service signs a grant.

The relay is a feature of the BasaltVault service and needs a BasaltVault account; during the alpha its use is bounded by the account's alpha limits. It is not the [page relay channel](vault-channel.md#vault-channel): that one pairs a portal page with the engine, this one carries the engine's database connection. They share the engine's signing key and nothing else.

### When the engine uses the relay

Only when all of these hold; otherwise the engine connects directly, as before, and ignores any grant.

- **The setup code says so.** `basalt init --remote` adds `"network": "WEB_ONLY"` to a connect-only code when its own check finds a web-only network ([The reach reason `WEB_ONLY_NETWORK`](setup.md#web-only-networks)). The code's fingerprint covers it.
- **The person approved it.** For such a code the connect page asks the person to sign in, and shows the [disclosure](#the-disclosure) inside the one approval. The connect service then returns a grant with the address ([`CollectAddress`](connect.md#the-address-hand-off)). Without a grant the engine never uses the relay, whatever the network does.
- **The engine repeats its network check** when it collects. When the network is no longer web-only it connects directly and ignores the grant.
- **The host is one a built-in trust profile covers** ([Trust profiles](trust.md#trust-profiles)): in the first version, Supabase's pooler and its direct host (`db.<ref>.supabase.co`). Any other host is not sent through the relay: the engine reports the problem `ADDRESS_INVALID`.

The relay is never used for the CLI's own database commands, and nothing goes through it before the person approves.

### The invariant

The relay is acceptable only because it cannot read or change what it carries. The engine enforces this itself, whatever the relay, the grant or the connect service say:

1. **`sslmode=verify-full`, always.** A setup whose connection would use a lower mode never uses the relay (the engine reports a problem instead), including one the page offered below `verify-full`.
2. **Roots come only from the engine:** the compiled-in trust profile for the host, never the system roots, and never a pin read through the relay or anything the relay, the connect service or the Vault delivers. A relay setup has no pin.
3. **The TLS server name is the database host**, not the relay's. The engine dials the relay through the connection's dial hook and keeps the database host in its connection settings.
4. **Channel binding where the host offers it**, chosen from the built-in profile and never probed through the relay: `channel_binding=require` for a direct host (`db.<ref>.supabase.co`), with no fallback, and `channel_binding=disable` for a pooler host, which does not offer it and relies on `verify-full`.
5. **The grant must match the address.** The engine refuses a grant whose host or port differs from the address it collected (the host in canonical form: lowercase, as the shape rules of [The engine and a connect-only code](setup.md#the-engine-and-a-connect-only-code) read it), and a grant whose `sub` (the engine id) is not its own. A grant is for one agent: the engine refuses one whose `agent` differs from the agent it is stored or renewed for. A renewal keeps the grant's database access: the engine refuses a renewed grant whose `accessId`, `agent`, `host` or `port` differs from the grant it replaces, and keeps the old one.

A relay that tampered, or forwarded to another server, fails the certificate check or the login. A relay that answers `N` to the SSLRequest gets no startup message: the engine refuses to continue in plain text.

| Party | Trusted for | Never trusted for |
|---|---|---|
| Engine | Everything: it is the person's software | |
| Connect service | Who may use the relay, and the grant's limits | Confidentiality: it cannot make the engine trust a root, a pin or a lower `sslmode` |
| Database relay | Availability | Confidentiality and integrity |

### The socket

`wss://<relayHost>/v1/engines/<engineId>/database`, one WebSocket per Postgres connection. `<relayHost>` is the grant's `aud`, and the engine dials it only when it is one of the hosts compiled into the binary (`db-relay-us.basaltvault.app`, `db-relay-eu.basaltvault.app`, `db-relay-sea.basaltvault.app`); the engine refuses a grant that names any other host. `relayUrl` in `engine.json` overrides the whole URL for development and tests only, with a `ws://` URL on a loopback address (as `vaultUrl` does, [Configuration and status](vault-channel.md#configuration-and-status)); anything else is refused when the config is loaded. The connect service picks the region when it signs the grant, so the engine never picks one: it dials the grant's host.

1. **Open**, with the header `basalt-engine-key: <signing key SPKI, base64url>`. The relay refuses (`GRANT_INVALID`) a key that is not a valid P-256 SPKI or does not hash to the path's `engineId`.
2. **`GRANT`** (engine to relay, the first message, never in the URL, so request logs cannot hold it): `{ "type": "GRANT", "version": 1, "grant": "<the grant token>" }`.
3. **`CHALLENGE`** (relay to engine): `{ "type": "CHALLENGE", "challenge": "<32 random bytes, base64url>" }`. Chosen by the relay, fresh and single use per socket, valid for 10 seconds.
4. **`AUTH`** (engine to relay): `{ "type": "AUTH", "version": 1, "sig": "<signature>" }`, ECDSA P-256 by the engine's signing key ([Primitives and encodings](vault-channel.md#primitives-and-encodings)) over `basalt-db-relay-auth.1\n` + the challenge as sent (base64url) + `\n` + the grant's `jti` + `\n` + the relay host the engine dialed, with nothing after it. The host is the one the engine dialed, so a grant seen in transit, or a signature made for another relay, cannot be replayed.
5. **Checks** at the relay, in this order: the grant's signature (`alg` `ES256` and the `typ` exactly), its `sub` against the signing key, its `exp` (5 minutes of skew either side) and its [lifetime cap](#the-grant), that its `aud` is this relay host, the `AUTH` signature, the grant's revocation and its limits. Any failure closes the socket with the code in [Close codes](#close-codes).
6. **`READY`** (relay to engine): `{ "type": "READY" }`. From here, every message is a binary message carrying raw bytes of the Postgres connection, exactly as the TCP stream has them, with no framing of our own, in both directions. The first bytes the engine sends are Postgres's 8-byte SSLRequest; the relay answers as the database does.

The text messages are JSON per [`relay-message.schema.json`](../api/connect/relay-message.schema.json), at most 4 KiB. The relay then resolves the database host itself, checks every address against the refused ranges ([Limits](#limits)), dials the checked address on the granted port, and checks the first bytes for the grant's `protocol`. For `POSTGRES` that is the SSLRequest, then a TLS ClientHello whose SNI equals the granted host. Anything else is closed `PROTOCOL`. Another protocol needs its own first-bytes check and its own ports, and they are added here when a store that uses it exists. Backpressure is TCP's, on both legs.

A WebSocket ping every 30 seconds from the relay, each with 10 seconds for its pong, and 2 missed pongs close the socket: a bot's computer that was paused never sends a close, and a dead peer is closed within 70 seconds, so its connections stop counting against the open-connection limit about then. A ping does not count as activity for the idle timeout. A ping that fails while the relay's write to the database is blocked is not a missed pong; the idle timeout ends such a connection.

### The grant

A JWT ([RFC 7519](https://www.rfc-editor.org/rfc/rfc7519)) in compact JWS form ([RFC 7515](https://www.rfc-editor.org/rfc/rfc7515)), one string:

- **Header:** `{"alg":"ES256","typ":"basalt-db-relay-grant.v1+jwt","kid":"<key id>"}`. The `typ` is the grant's domain and version: a JWT with any other `typ` is not a grant, and a new version gets a new `typ`. `alg` is `ES256` only, never `none` or an HMAC. `kid` names the connect service's signing key that signed the grant.
- **Claims,** per [`relay-grant.schema.json`](../api/connect/relay-grant.schema.json): `aud` (the relay host, a lowercase host name; the engine accepts only the relay hosts compiled into its build, in a release the three above), `sub` (the engine id), `jti` (the grant id, a UUID), `iat` and `exp` (NumericDate, whole seconds; `iat` is the second the account service allowed the grant, which may be up to one second ahead of the relay's clock, and `exp` is 24 hours after it), `accountId` (opaque), `accessId` (the access id, below), `agent` (the name of the agent whose database access the grant is for), `protocol` (`POSTGRES`, the only value), `host` (lowercase), `port` and `limits` (`openConnections`, `dailyBytes`). It holds no database name, user, password or email.
- **The access id.** A **database access** is one agent on one database, approved once on the connect page. The account service makes its record, pending, when the person approves the setup, names it by an **access id**: opaque, 22 base64url characters (`^[A-Za-z0-9_-]{22}$`), and required in every grant, and makes it active when the engine collects ([Sign-in for a web-only setup](connect-accounts.md#sign-in-for-a-web-only-setup)). The connect service puts the hold's access id, the one the account service answered at `RunSetup`, into the grant at collect, and copies it from the old grant at renewal; it never takes one from a request. The relay keys revokes, open connections and usage by the access id, and needs no database host or name for that. The same agent approved on another database is a new access with a new access id; the earlier access stays active, and counts toward the account's databases, until the person revokes it in the account.
- **Signature:** ES256 by a key of the connect service. The relay holds only public keys, and checks the signature with `alg` pinned to `ES256`, the `typ` exactly and `aud` equal to its own host. The connect service, the relay and the engine read it with the same JWT library. **The engine does not check this signature**, and nothing relies on it: it reads the claims, with the same `typ` and `alg` rules, only to compare them with what it collected (invariant 5) and to know the expiry and limits. A forged grant is refused by the relay, and a grant with the right claims is useless without the engine's key. The engine stores the token as an opaque string.
- **Signing keys.** Each environment (production, staging) has its own signing key, and its relays trust only that environment's published key set (JWKS), checking the signature with the key the header's `kid` names; a `kid` not in the set is a bad signature. After a routine rotation the old public key stays in the key set for 8 days (the grant's 24-hour life plus the 7-day renewal window), so every grant it signed can still be checked and renewed; a leaked key is removed at once. The engine does not check `kid`: it reads the claims only.
- **Lifetime cap.** The relay refuses a grant whose `exp - iat` is over 24 hours plus a 60-second clock margin as an invalid grant (`GRANT_INVALID`), whatever its signature. Revokes are held 25 hours, so a longer grant could outlive its revoke.
- **Issued** only by the connect page approval that showed the disclosure, and returned in `CollectAddressResponse.relayGrant` ([The address hand-off](connect.md#the-address-hand-off)), beside the address. The engine keeps one grant per agent, since each agent has its own database: `<stateDir>/<agent>.relay-grant.json` (`0600`, atomically written, as the key file is), and never logs it: it names the database host. It stores an agent's grant at collect only when it chooses the relay and the grant passes invariant 5, and forgets it when a later collect for the same host and port chooses the direct path or the person says no to the database. Another agent's setup never replaces it, and an agent's connections use only its own grant, never another agent's, even for the same host and port (two agents' roles on one database): an agent without a grant connects directly.
- **Lifetime: 24 hours,** renewed at half its life, about every 12 hours, and before a new connection when the grant is already past half its life (a bot's computer that was paused). The engine sends the connect service its current grant with a fresh signature of its engine key ([Renewing a relay grant](connect-accounts.md#renewing-a-relay-grant)), and receives a new grant when the account still allows the database (not revoked, within its plan). The person sees nothing. When no grant is issued the old one runs out, the relay closes `GRANT_EXPIRED`, and the engine reports why ([Failures](#failures)). Renewal accepts a grant that expired up to 7 days ago with a fresh signature; older than that, the person approves again on the connect page. The renewal names no database: the access is the grant's `accessId`, and the engine refuses a renewed grant for another `accessId` and keeps the one it holds. The engine keeps its grant and retries with backoff when the connect service is down, answers `unavailable` (whatever the reason, such as `ACCOUNT_SERVICE_UNAVAILABLE`), `RATE_LIMITED` (waiting at least `retryAfterSeconds`) or `CLOCK_SKEW`.
- **Open connections** keep their grant until their own 30-minute lifetime ends; new ones use the new grant. The relay closes a connection at its grant's expiry only when renewal failed.
- **Revokes** reach the relay as events within seconds. The relay also re-reads the console's recent revokes (`ListRecentRevokes`) before admitting a connection when its last read is older than 60 seconds, and every 60 seconds while any connection is open, so a lost revoke event is caught within about a minute. The 24-hour expiry stays the last backstop.
- **Plan changes.** Nothing sends plan changes yet. Before anything does, the plan-change event gets a `changedAt`, the relay applies one only when it is newer than the one it holds, and the relay reloads plans when it starts.
- **Revokes.** A revoke names exactly one of an access id or an account id, never a grant id (a grant's `jti` changes at every renewal), and always carries the second it took effect. A revoke without that second, or naming both or neither, is malformed: the relay refuses it and never treats it as either kind. A revoke of an access id ends every grant with that `accessId` whose `iat` is at or before its second. Only the access id (or, for a whole account, the account id) decides what a revoke ends: an engine id or agent in a revoke, an event or a log is for display and logs only, and no check keys on it. A revoked access is never allowed again: setting the bot up again approves a new access, with a new access id, which the relay serves at once while it still holds the revoke. Revoking a whole account ends every grant with its `accountId` issued at or before the revoke. A removal of BasaltDB from the database ([The database relay on removal](connect-accounts.md#the-database-relay-on-removal)) revokes each of its accesses the same way. The relay refuses such a grant as a revoked one (`GRANT_EXPIRED` once renewal fails), and its renewal is refused `REVOKED`.
- **Closing on a revoke.** On a revoke the relay closes the database (TCP) side of each connection it covers at once, then sends the WebSocket close 4100 `GRANT_EXPIRED` and waits for the engine's close. Nothing the engine sends after the revoke reaches the database.

### Limits

The limits travel in the grant; the relay enforces them with counters in memory. The engine never raises its own.

| Limit | Value |
|---|---|
| Ports | Per `protocol`: `POSTGRES` 5432 and 6543 only. The connect service signs no other, and the relay refuses any other |
| Open connections per database access (access id) | `limits.openConnections`, at least 2 (3 in the alpha limits). A database access is one agent's access to one database ([The grant](#the-grant)). The relay counts per `accessId`, not per grant, so a renewed grant does not double the allowance; the engine refuses a grant below 2, and the relay closes one `GRANT_INVALID`. On the relay path the pool is one below this number (and never above the engine's own default of 4), and the engine's own single connections (the setup finisher's login, the self-removal check) share the one slot left, one at a time, waiting for it, so the total never passes the limit. The pool is sized when the agent is built: a renewal that changes the limit has the engine build the agent anew, and a grant adopted with a collected address arrives while the agent is connect-only, which has no pool, and its setup ends in a rebuild |
| Connection lifetime | 30 minutes. The engine's pool retires a connection after 25 minutes plus up to 2 minutes of jitter, so before it |
| Idle timeout | 10 minutes with no bytes in either direction. The engine's pool closes a connection idle for 5 minutes, and on the relay path the engine clamps the agent's statement timeout (5 seconds by default, whatever an operator sets) to 9 minutes, below that |
| Bytes per day, per account | `limits.dailyBytes` (1 GB in the alpha limits), counted per UTC day, in memory: a relay restart resets it |
| Attempts and failed dials | Per account, 60 connection attempts and 10 failed dials per minute (`RATE_LIMITED`), in memory. A dial fails when the host does not resolve, resolves into a refused range, or does not answer, so one account cannot probe or flood a host |
| Refused addresses | The ranges the engine refuses ([Where the runner connects](connect.md#where-the-runner-connects)), and the relay's own cloud's internal and metadata ranges |

One database belongs to exactly one region, so a grant's limits stay inside one relay.

### Close codes

WebSocket close codes with the name as the close reason, sent by the relay. They are outside the [page relay channel's](vault-channel.md#close-codes) registry. A code only decides what the engine tells the person; nothing else trusts it.

| Code | Name | When | What the engine tells the person |
|---|---|---|---|
| 4100 | `GRANT_EXPIRED` | The grant ran out and renewal failed, or the grant was revoked | Why the grant could not be renewed, or the next one collected: revoked, another account's access, the plan, the account deleted, a grant the connect service does not accept (`GRANT_INVALID`, `GRANT_TOO_OLD`), or the connect service unreachable |
| 4101 | `GRANT_INVALID` | A bad signature, another engine, a wrong host or port, a bad key header, a missing or invalid `agent` or `accessId` claim, `openConnections` below 2, a lifetime (`exp - iat`) over 24 hours and 60 seconds | An internal error; set up again |
| 4102 | `CONNECTION_LIMIT` | Open connections at the grant's limit | Nothing: the pool is sized to the limit, so this means a bug |
| 4103 | `BYTE_LIMIT` | The daily byte cap is reached | The cap and when it resets |
| 4104 | `PROTOCOL` | A message out of place, or first bytes that are not what the grant's `protocol` starts with (for `POSTGRES`, an SSLRequest and a ClientHello for the granted host) | An internal error |
| 4105 | `DATABASE_UNREACHABLE` | The relay's dial failed before TLS. The close reason carries the dialed address: `DATABASE_UNREACHABLE <ip>:<port>`, or `DATABASE_UNREACHABLE [<ipv6>]:<port>`; just `DATABASE_UNREACHABLE` when the host did not resolve | The problem `RELAY_DATABASE_UNREACHABLE`: the database is down, or its host banned the relay's outgoing address after wrong passwords, a ban that clears in 30 minutes; the message names the database address the relay dialed |
| 4106 | `RATE_LIMITED` | Too many attempts or failed dials in a minute | Wait and retry |
| 4107 | `ADDRESS_REFUSED` | The granted host resolves into a refused range | The reach reason `ADDRESS_REFUSED` ([Connect](connect.md#where-the-runner-connects)), which the engine reports as the problem `ADDRESS_INVALID` |

The engine keeps the close reason, and reads it only for 4105, to name the address the relay dialed; a reason that is not `DATABASE_UNREACHABLE` and an address is ignored. In a reach report 4107 is the reason `ADDRESS_REFUSED` and 4105 is `NO_ROUTE`. The refused ranges are the engine's own ([Where the runner connects](connect.md#where-the-runner-connects)) and the relay's cloud ranges; the relay keeps its copy of the engine's list identical, and its tests compare the two.

A connection that reaches its lifetime or idle timeout is closed with 1000.

### Failures

- **The relay is down or redeploying.** Reads and writes stop; a transaction in progress fails and is not applied. The engine retries with backoff (1 to 60 seconds), `status` shows the relay as unreachable (`relay.state` `UNREACHABLE` and the problem `DATABASE_UNREACHABLE`, whose message says the relay does not answer) and the engine does not fall back to a direct connection, which cannot work on this network.
- **The grant cannot be renewed, or, planned, a `WEB_ONLY` setup's collect is refused** ([Accounts on the connect service](connect-accounts.md#accounts-on-the-connect-service)). `relay.state` is `UNREACHABLE` and the problem says why, with its next steps ([Next steps](next-steps.md#next-steps)):
  - `RELAY_GRANT_REVOKED`: the relay was turned off for the database in the account (the access was revoked, or BasaltDB was removed from the database), the account was deleted, the grant ran out more than 7 days ago, or the connect service does not accept the grant (`GRANT_INVALID`); at collect, the access was revoked after the approval or is active under another account (`REVOKED`, `ACCOUNT_DELETED`, `ACCESS_OTHER_ACCOUNT`). The agent runs `basalt init` for a new link, and the person approves it again.
  - `RELAY_PLAN_LIMIT`: the account's alpha limits allow fewer databases, at renewal (`PLAN`) or at collect (`DATABASE_LIMIT`, after which the engine keeps polling). The person revokes another database in the account, or removes BasaltDB from it. A person never reads the word plan: the code names stay.
  - `DATABASE_UNREACHABLE`, whose message says the connect service could not renew the grant, when the grant ran out while the service did not answer. The engine keeps trying.

  After a refusal the engine stops renewing until a new grant is collected or the engine restarts.
- **The daily byte cap is reached** (close code `BYTE_LIMIT`): the problem `RELAY_BYTE_LIMIT`, whose message names the cap and when it resets (the start of the next UTC day). The person waits.
- **Close code `DATABASE_UNREACHABLE`.** The relay answers, but the database refused or dropped the relay's own connection to it. The engine reports the problem `RELAY_DATABASE_UNREACHABLE`, not `DATABASE_UNREACHABLE` (which means the relay itself does not answer). Its message names the likely cause and the database address the relay dialed, when the close reason names one: the database is down, or its host banned the relay's outgoing address after wrong passwords, an address every relay user shares. A ban, and any allow list, are on the relay's outgoing address, not on the address the message names; that outgoing address is not fixed yet, so the person waits for the ban to clear (30 minutes for Supabase) or lifts it in the project's settings. The engine keeps retrying with backoff. A close that comes during the probe, before the person confirmed the database, is the same problem in the setup's `status`, with the same message.

### Probing and the first login

The relay cannot tell a failed login from a good one, because the login happens inside TLS, and some hosts ban an address after two wrong passwords. So on the relay path:

- the reach probe is **only the TLS handshake and the certificate check**, with no login ([The engine and a connect-only code](setup.md#the-engine-and-a-connect-only-code)): one socket, the SSLRequest, a TLS handshake that verifies the database's certificate for its host name against the built-in profile's roots alone, then the socket is closed. No startup message, no user and no password reach the database. The host name is not resolved on the bot's machine, and no pin is read or written. Channel binding is not probed: it comes from the profile (invariant 4). A certificate that does not verify, or a plain-text answer, is `DATABASE_UNREACHABLE_FROM_BOT`; a host no built-in profile covers, or a close `ADDRESS_REFUSED`, is `ADDRESS_INVALID`; a close `DATABASE_UNREACHABLE` is `RELAY_DATABASE_UNREACHABLE` ([Failures](#failures)). A probe that ends on the relay's side (the relay does not answer, `RATE_LIMITED`, a grant close, any other close) says nothing of the database: the setup keeps waiting with no problem, and the engine probes again a minute later;
- the first real login uses the agent role's password, and only after the person confirmed the database;
- every login through the relay is **one connection, alone**: the agent's pool and the engine's own single connections (the setup finisher's login, the self-removal check) log in one at a time, each waiting until the database answered the one before, so parallel wrong-password logins cannot happen, also after a password changed under a running pool;
- a refused login through the relay (SQLSTATE class `28`, or a pooler answering `Tenant or user not found`) is sent once: the engine sends that credential again neither from the pool nor from a single connection. Every later connection with it fails at once with `28P01`, without dialing the relay, and `status` reports `CREDENTIAL_REJECTED`. A class `28` refusal is kept across restarts in `<stateDir>/<agent>.relay-refused.json` (`0600`, next to the grant) as an HMAC-SHA256 of the credential under the engine's own random key (`<stateDir>/relay-login.key`, `0600`, made once without replacing one already there, and read once per engine run), never the password. A pooler's `Tenant or user not found`, which a pooler may answer for a moment, is kept in memory only, until the engine restarts. A login that succeeds clears the kept refusals: the credential changed (the person's fix through `basalt init`). Deleting `<stateDir>/<agent>.relay-refused.json` and restarting the engine lifts every refusal by hand;
- a `.pending` credential, which the database refuses until the person runs its code, is tried only after the engine's own credential shows the setup recorded or is refused (the code changed the password), one check at a time. A `.pending` credential the database refused is not tried again, also after a restart: its keyed hash is kept in the same file, in a list of its own that a successful login does not clear, until the `.pending` file changes or is gone; a pooler's `Tenant or user not found` for it is kept in memory only, for the engine's run. Its refusal is not one of the agent's refused credentials.

### Through the pool

Every connection the engine makes goes through one dial hook. A laptop that sleeps and a bot's computer that is paused while idle both wake with every open connection dead, through the relay or straight to Postgres, so on every path: a pooled connection idle for a second or more is checked with a ping before it is handed out and discarded when the ping fails, and the ping waits at most 5 seconds, so a connection that died in sleep is replaced within that bound instead of when TCP gives up. An agent's read (`query`) that fails because its connection was lost before any row of it arrived is run once more, in a new read-only transaction on another connection; a write, and anything else that runs in a write's transaction, is never run again: the error is returned and the agent decides. The rerun reads the guard's lookup of guarded tables again, and those rows count toward the call's result budget once per run. The engine's own reads rely on the ping alone. On resume, when the grant is past half its life, the engine renews it before dialing.

### What the relay sees

**Sees:** the bot computer's IP address; the engine id and the access id; the database host, port and resolved address; when each connection opens and how long it lasts; byte counts, packet sizes and timing; the cleartext part of the TLS handshake (the server name, the server's certificate).

**Never sees:** the password, the database user or name, statements or rows. The Postgres startup message is sent after TLS.

**Keeps:** usage totals per account and access id (connections, connection time, bytes in and out) and a count of refusals and limit hits, for billing, limits and abuse; no database host, address or per-connection figure. Its log has an event name, the engine id and a close code.

### The disclosure

Shown on the connect page inside the approval, only for a `WEB_ONLY` code, and part of the approval the person already gives:

> This bot's computer can't reach databases directly. Its encrypted connection to `<host>` will pass through BasaltVault's database relay. We can't read it, and any change would be detected and refused; we can see that the connection exists, when, and how much data.

The data stays in the person's database; what changes is that its encrypted transit passes through the relay. A person who allows the relay's address in their database's network settings lets every relay user pass that check: the password still guards the database.

### Tests the relay path must pass

Checked on every build, the way the [Vault's](vault-channel.md#what-the-vault-sees) hostile tests are:

- a hostile relay with its own certificate for the database host, signed by a root the engine lacks: the engine refuses, and no byte after the ClientHello reaches the hostile side;
- a hostile relay with a public-root certificate for another host, or one that forwards to another server with a valid certificate for its own name: refused on the host name;
- a hostile relay that offers a root, a pin or a lower `sslmode` through any message or close reason: ignored;
- a hostile relay that answers `N` to the SSLRequest: refused, and no startup message in plain text;
- a setup below `verify-full`, a host no built-in profile covers, and a grant whose host or port differs from the collected address: the relay is never used;
- the TLS server name is the database host when dialing through the dial hook, pinned by a test;
- three connections and a wrong password: exactly one login reaches the database, and a fourth connection, or one after a restart, dials nothing;
- channel binding (`SCRAM-SHA-256-PLUS`) works on a direct host while every login waits its turn;
- the reach probe through the relay: a TLS handshake for the database host and no startup message.
