# Architecture

Where code lives in this repo and which package may import which. The behaviour of every surface is fixed in [CONTRACT.md](CONTRACT.md); [docs/architecture.md](docs/architecture.md) tells how the pieces work together at runtime (one binary, the guard, how a held write reaches approval). This page is about the code layout, and a Go test enforces it (`internal/testkit/archtest`).

## Layers

```
cmd/basalt/main.go             the one binary: main() calls app.Main. Nothing else lives here.
internal/app                   the composition root: parses the command line, builds every adapter and hands it to the services; also wires the served agent (agent_*.go)
internal/<domain>              the domain's use cases (the service): the order of the steps; declares its ports; no SQL, HTTP or files
internal/<domain>/in/<name>    inbound adapters of the domain, for example <domain>cli, <domain>mcp, <domain>page. Translate a request, call the service
internal/<domain>/out/<name>   outbound adapters of the domain: files, the OS, the network. Implement the service's ports
internal/platform/<name>       shared adapters. Inbound servers: httpserver, mcpserver, pageserver, shim, cli. All the rest is outbound: postgres/*, vault, osservice, keyfile, bothost
internal/config                the engine config file
internal/core                  types, decisions, codecs; no I/O
internal/lib                   helpers with no BasaltDB knowledge
web/                           route data and embedded pages
internal/testkit               shared test fakes and the architecture test
pkg/                           public Go API: only what other repos import (setup, trustprofile, trustprofile/trustprofiletest, trustpin)
api/                           the contract files: proto, schemas, vectors
```

The domains are `agent`, `approval`, `engine`, `handoff`, `ledger`, `links`, `pii`, `plugin`, `revert`, `setup` and `status`. A domain has a root package (its service) and only the `in` and `out` folders it needs. For example, `internal/revert` is the revert use case, `internal/revert/in/revertmcp` and `internal/revert/in/revertpage` are its MCP tools and its signing page, and `internal/setup/out/credfiles` is the setup domain's credential file adapter.

A service never talks to Postgres, the network or the disk itself. It declares the interface it needs (a port) and an outbound adapter implements it. `internal/app` builds the adapters and passes them in. Inbound adapters (`internal/<domain>/in`) take the requests that reach the engine while it runs and call a service.

`api/` is the wire contract: the files other programs read (proto, schemas, vectors). `pkg/` is the Go contract for other repos: types and forwards to code under `internal/`, with no logic of its own. `TestPkgIsTheDocumentedPublicAPI` fails when the packages under `pkg/` differ from the tree line above, and on a function there that is more than a forward; `pkg/trustprofile` and `pkg/trustpin` are type aliases and forwards to `internal/core/trustprofile` and `internal/core/trustpin`, which take the system's and the public roots as an argument (the forwards pass `internal/lib/certroots`; the TLS chain read is `internal/lib/pgtls`); `pkgForwards` in `internal/testkit/archtest` names those two edges, and a new or stale one fails, and `pkg/trustprofile/trustprofiletest` forwards to `internal/testkit/trusttest`; the functions that still hold logic (a few in `pkg/setup`) are in its baseline in the test's source, which fails on an entry that no longer holds; a reviewer keeps it from growing. `pkg/setup` is the second composition root: another program calls it directly, with no `internal/app`, so it builds the adapters the setup service needs, the Postgres setup store (`internal/platform/postgres/setupstore`) and the providers of a tenant (`internal/platform/provider/supabase`, see below), and passes them in. It is the only package under `pkg/` that may import an outbound adapter, and those two only. What it imports beyond the `pkg` row below (the setup and handoff services, four core packages, the setup store and the Supabase provider) is listed in `internal/testkit/archtest/pkg_imports_allowlist.txt`, one `<package>: <import>` line each; the list only shrinks, and a line of another form or for a package outside `pkg/` fails.

`internal/platform` holds what no single domain owns. Its inbound packages (`httpserver`, `mcpserver`, `pageserver`, `shim`, `cli`) serve a transport for every domain; every other package there is an outbound adapter: one that more than one domain uses, such as the Vault client, or any Postgres adapter (see step 2 of "Where does this code go"), such as the Postgres store and the guard installer.

A database provider's rules live in `internal/platform/provider/<name>`, never in core. Some providers serve many databases at one shared address and pick one by a name in the login, the setup code's `tenant` (CONTRACT.md, Setup, Tenants). `internal/core/setupcode` holds the tenant and declares `setupcode.Provider`, one method per question it asks: the tenant a connection string names, the hosts it is allowed on, the login user a role uses there, the role a login user names, how the person reads it, the summary's warning for the provider's own schemas, and whether its shared server offers channel binding. The functions that need an answer take the list of providers (`setupcode.Providers`) and ask the one that allows the tenant at the host (`Providers.For`), so two providers never answer for each other's tenants; core keeps no registry. `internal/app` builds the list once (`setupbackend.Providers`) and passes it to the handoff prober and pending setup, the setup page, `basalt init --remote` and the setup contract; `pkg/setup` builds the same for its callers. Supabase is the one provider today (`internal/platform/provider/supabase`); the Postgres adapters that choose channel binding by host (`guard`, `pgdial`) import it directly. A new provider is a new package there and one line in each list, with no change to core. Trust profiles are data, not providers: a built-in profile's JSON names its provider for the confirm step.

## Import rules

Each row lists what a package in that layer may import from this repo. Anything not listed fails `TestArchitecture` in `internal/testkit/archtest`. Which layer a package is in follows from its path: `internal/platform/{httpserver,mcpserver,pageserver,shim,cli}` and `internal/<domain>/in` are inbound; the rest of `internal/platform` and `internal/<domain>/out` are outbound; `internal/<domain>` is a service. `TestNewTreeLayers` holds that table.

| Layer | May import |
|---|---|
| lib | lib |
| web | core, lib |
| core | core, lib, api |
| config | core, lib, api |
| service | service, config, core, lib, pkg, api, web |
| outbound | outbound, config, core, lib, pkg, api, web |
| inbound | inbound, service, config, core, lib, pkg, api, web |
| app | everything |
| cmd | app, service, inbound, config, core, lib, pkg, api, web (not outbound) |
| pkg | pkg, lib; `pkg/setup` also the packages in `pkg_imports_allowlist.txt`; `pkg/trustprofile` and `pkg/trustpin` also their own core package, each edge named in `pkgForwards` (another program needs the engine's own trust code) |
| api | api |
| scripts | everything (smoke programs and tools, not shipped) |
| e2e | everything (the release end-to-end test) |

Three more rules sit on top of the table, all in `internal/testkit/archtest`.

- **A service imports no driver, directly or through another package.** `TestArchitecture` fails a non-test file under a domain root that imports `github.com/jackc/pgx` (including `pgconn`), `database/sql`, `net/http`, or a protocol client library: `connectrpc.com/...`, `google.golang.org/grpc/...` or a client generated from the module's protos (an `api/` package named `<pkg>connect`, such as `connectv1connect`; the proto messages are allowed). The service declares a port and an outbound adapter holds the driver or the client. `net/http`'s sub-packages (`httptest`, `httputil`) count too. The portal check fetches through `status/out/portalfetch`; the connect service's calls go through `handoff/out/connectrpc`, which implements `handoff.SetupService` in the types of `core/connecthandoff` and maps the service's refusals to the engine's errors. `TestServicesLinkNoDatabaseDriver` runs `go list -deps` for every domain root on linux and darwin and fails when a database driver is among the transitive imports, with no exception: `pkg/trustprofile`'s `TrustTLS` and `ExplainTLS` take a host and its `*tls.Config`, and `pgdial` holds the `pgconn` glue that calls them for each host.
- **A platform inbound package imports no domain service.** `httpserver`, `mcpserver`, `pageserver`, `shim` and `cli` serve every domain, so none of them may import one domain's use case. What they need from a domain they take as a port that `internal/app` fills in. The packages that still break this are in the baseline (below), and the list only shrinks.
- **Only `internal/app` installs the plugin path rule.** No other non-test file calls `UsePathRules` on the plugin package; test files and the test helper packages are exempt, as they are from the layer rules.

An inbound adapter translates; it does not reach an outbound adapter or another domain on its own. `TestInboundOnlyTranslates` (`internal/testkit/archtest`) runs `go list -deps` on linux and darwin and fails when an inbound package links an outbound package at any depth (none does), and on any import from a domain's `in/` package into another domain (its service, `in/` or `out/`) that `crossDomainInbound` does not list with its reason. The test's list is the authority; today it holds these edges:

- `approvalmcp` → `revertmcp`: the approval tools return the pending revert the revert tools describe (the approval service's `PendingEntry` carries a `revert.PendingRevert`).
- `approvalpage`, `pluginpage` and `revertpage` → `internal/links`: the pages use the link types and errors.
- `enginecli` → `internal/plugin` (the plugin upload rule) and → `statusmcp` (the engine-down answer).
- `handoffcli` → `internal/setup` (setup's SQLSTATE constants) and `handoffmcp` → `internal/status` (the readiness types).
- `setupcli` → `internal/engine`, `enginecli` and `internal/handoff`: it installs the engine service, reads its crash loops and the handoff's login refusal.
- `statusmcp` → `internal/engine`: the engine's abandoned-run message.

A new edge fails until it is listed, and a listed edge that is gone fails too. `TestInboundImportsNoDriver` fails a non-test inbound file that imports a database driver, with no file listed: the CLI shell gets its connections through its `Host` port in driver-free types, and `internal/app` fills it with pgdial.

Test files and the test helper packages are exempt from the layer rules, core purity and the decision rule. A test helper is named `<x>test` and sits in package `<x>` (`guardtest`, `passkeytest`, `textruletest`, the core test oracles), or sits under `internal/testkit` or `internal/plugin/out/plugintransport/testnotifier`; the test finds them by that shape. A program (`package main`, anything under `cmd/`) is never a helper by its name, and the three helpers that sit elsewhere (`mcptest`, `pagetest`, `adaptertest`) are named in the test. No other non-test file imports a test helper (`TestArchitecture`); the smoke programs under `scripts/` may.

Every package under `internal/` sits in one of the layers above. A new domain, or any other new top-level directory under `internal/`, needs a row here and an entry in the test.

## Code conventions

These rules sit beside the layer table. Each says what checks it; where a part has no check, review is the guard.

- The service edges: `TestServiceEdgesMatchArchitecture` reads the list in the first rule below and compares it with the imports. The build order in `internal/app`: review.
- No `Set*` on a service, `Tools(port, mount)`, one admin-credential wrap in app, and the file names in a domain's root: `TestShapes`, with today's breaks in `shape_baseline.txt`.
- Where `internal/app` implements a port, the method only forwards: `TestPortMethodsOnlyForward`, and `TestServiceMethodsOnlyForward` for the methods of app's agent `Service` (both in `internal/app`). Their lists of methods that still hold logic are empty. The methods that build the services are listed with a reason, and so is one method that joins two adapters which may not import each other (`portGlue`: `sessionDispatcher.Dispatch`, between the Vault channel and the pages API). That the consumer declares the port, and in `ports.go`: review.
- An inbound adapter only translates: `TestInboundOnlyTranslates` and `TestInboundImportsNoDriver` (above) check its imports; that it calls one service is review.
- Code lives with its callers: review.
- Type names that reach output: the served goldens.
- Export only what production code calls: `make deadcode` fails a function no production code reaches; types and variables are review.
- Options before construction: review.

The rules:

- **Services may depend on services, one way.** Today: `agent` → `approval`, `ledger`, `links`, `pii`, `revert`; `approval` → `links`, `revert`; `revert` → `links`; `handoff` → `setup` (the login proof); `plugin` → `links`, `status`; `status` → `handoff`. Go refuses a cycle, and archtest compares this list with the imports, so a new edge is a change here. Before adding an edge, check whether what you need is shared wording for the agent, which belongs in `core/guidance`.
- **A service gets every port in its constructor, named `New`.** No service is handed a dependency after it is built: archtest fails an exported `Set*` method on a domain's `Service`. A use case that only reads another domain's data reads it through the store's adapter, which `internal/app` passes in, not through that domain's service: delivery reads the approval records and the column order from the store, and revert reads the statement timeout from the store's limits. So no two services ask each other, and `internal/app` builds them in one order: `status` → `links` → `revert` → `approval` → `agent` → `plugin`. A loop that is truly two-way gets one named late connection, written here; there is none today.
- **The consumer declares the port.** The package that calls a port defines the interface, with one method per question it asks. A domain declares its ports in `ports.go`; a store-neutral domain's store ports may stay in `store.go`. In a domain's root no file, test files included, is named after the domain (`<domain>_test.go` excepted), the `Service` type is in `service.go` and `Core` and `Deps` are in `deps.go` (archtest `TestShapes`). Where `internal/app` implements a port, the method is a one-line forward.
- **An inbound adapter only translates.** It decodes a request, calls one service and encodes the answer. A domain's MCP package exports `Tools(port, mount)`; `internal/app` composes every domain's tools in a fixed order and wraps each one once with the admin-credential refusal. The degraded tool sets (`statusmcp.EngineDown` while the engine is down, `handoffmcp.ConnectOnly` while a connect-only setup waits) give app a `Call(tool)`, and app serves and wraps them the same way.
- **Code lives with its callers and its data,** not with the topic in its name. A builder that only the status report uses stays in `internal/status`, even if it talks about setup.
- **Type names that reach output never change.** The validator prints an argument struct's Go type name in MCP errors (`Key: 'confirmArgs.Database' …`), and the served goldens pin it. Never rename, export or alias an args or DTO struct, and look for `%T` and reflection before renaming any type.
- **Export only what production code outside the package calls.** No test-only exports; a test that needs internals lives in the package.
- **Tests set options before construction.** A test harness takes `opts ...option`, with `type option func(*settings)`, applied before the service is built; no test wires a service twice or swaps a dependency on a built service.

## Guards beyond the layer rules

These tests scan the source rather than the layer table. Each one fails on a new violation; one with a list of allowed cases or a baseline also fails on an entry that no longer matches, and each entry carries its reason. Four are in `internal/app`:

- **App forwards** (`TestServiceMethodsOnlyForward`, `TestPortMethodsOnlyForward`): see the code conventions above.
- **Config load guard** (`TestNoRootPathUsesPlainConfigLoad`): no code reads the engine config with `config.Load`, `LoadOpenRaw` or `LoadNoFollow`, or with a writer that reads it from a path before it changes it (`UpsertAgentVault`, `UpsertedVault`, `ClearSetup`, `UpdateConfig`, `RemoveAgents`), directly or through a setup port method that forwards one (`setup.EngineFiles`, `setup.ServiceHost`), because a process running as root must use the hardened read, `cli.LoadEngineConfig`. It walks every non-test file in `cmd/basalt` and all of `internal/` except `internal/config`, so code in a new package stays in view. The few allowed calls are listed with the reason each is safe.
- **Credential read guard** (`TestRootCredentialReadsAreChecked`): every read of an agent's credential file, in the same files, either happens in a function that calls `pgdial.CheckForeignDSN` or is listed with the reason root never connects with what another user wrote there. `TestCredentialReaderTableIsReal` holds the table of reader functions to functions that exist.
- **Agent-facing text** (`TestAgentFacingTextIsAgentLed`): the MCP instructions, tool schemas in `api/mcp`, next steps, engine strings and the agent docs never steer an agent to a `basalt init` that takes the admin connection string anywhere but a setup page. It checks the Go strings of every non-test file under `internal/` except the directories it names with a reason (the test kit), so a new package is checked without a list to keep; an exclusion whose strings would pass fails as stale.

The rest are in `internal/testkit/archtest`:

- **Service I/O** (`TestServicesDoNoIO`, `TestServicesDoNoHandleIO`): a service does no file, process or socket I/O itself, through the standard library or through the module's own helpers (`atomicfile`, the config reads); it reaches them through a port an `out/` adapter implements. The second test type-checks each domain root on linux and darwin and lists what a service does with an `*os.File` or `*os.Root` it holds. Today's breaks are in `serviceio_calls_baseline.txt` and `serviceio_handles_baseline.txt`.
- **Inbound** (`TestInboundOnlyTranslates`, `TestInboundImportsNoDriver`): see the import rules above.
- **Shapes and service edges** (`TestShapes`, `TestServiceEdgesMatchArchitecture`, `TestDomainNamedTestsExist`): see the code conventions above. `TestShapes` also holds every `uuid.New*` call to `internal/lib/uniqueid`: a `//nolint:forbidigo` directive is listed in `shape_baseline.txt` only on the line of the one call it silences.
- **Purity, `out/` and `pkg/`** (`TestLibKnowsNoBasalt`, `TestCoreHoldsNoState`, `TestOutAdaptersStayInTheirDomain`, `TestPkgIsTheDocumentedPublicAPI`): no string in `internal/lib` names BasaltDB or one of its `/v1/` paths; no exported core type holds a mutex or a `sync.Map`; a domain's `out/` package is imported only by its domain, `internal/app`, `pkg/setup` and the test kit, with one named exception (`platform/postgres/agentcatalog` uses `agent/out/sqllang`) and two imports in its baseline (`engine/out/binwatch` reads `status/out/updatecheck`'s switch, `platform/osservice` reads `plugin/out/pluginpath`'s root); and `pkg/` holds the documented packages, with forwards and types only. Each keeps its baseline in the test's source: an entry that no longer holds fails, and a reviewer keeps the list from growing, since `scripts/baseline-shrink.sh` reads only the registered files.
- **One home for codes and formats** (`TestErrorCodesAreNamedNotSpelled`, `TestPersonTimesUseOneLayout`, `TestStatementTimeoutSetInOneFile`, `TestConnectionsOpenThroughPgdial`, `TestSquirrelBuildersUseDollarPlaceholders`, `TestWireTagsSpellTheContract`): an error code or reason is its catalog's constant, never a literal where it is used; the time layout people read is `guidance.PersonTime`'s; one non-test site sets the session's `statement_timeout`; a Postgres connection opens through `pgdial`, never pgx's own constructors; every squirrel builder sets `PlaceholderFormat(sq.Dollar)`; and a Go `json` tag is camelCase and a `validate` `oneof=` value SCREAMING_SNAKE_CASE, except another system's names (GitHub's `tag_name`, MCP's `_meta`).
- **Trusted hosts in one place** (`TestTrustedHostsLiveInTheControlPlane`): a host under `basaltvault.app` (the portal, the connect service and its audience, the database relays, the passkey relying party, the Vault and the pages' content security policies) is spelled only in a profile of `internal/core/controlplane`; every other package reads it from there. The profile is chosen at build time and never at run time: `production.go` with no tag (every release; the release workflow runs `TestTheDefaultBuildIsProduction` and refuses a binary built with a tag), `staging.go` with `-tags staging`, `local.go` with `-tags local`. The documentation links are the listed exceptions.
- **One identifier quoter** (`TestOneIdentifierQuoter`): a SQL identifier is quoted by `internal/lib/sqlident.Quote`; no other non-test code doubles double quotes or uses `pgx.Identifier`, except the agent's display quoter in `agent/out/sqllang`, which quotes only where Postgres's `quote_ident` would.
- **Test hooks and copies** (`TestGuardMigrationHooksStayInTests`, `TestNoCopyOfTheWiredErrorsOrServiceManager`): the guard's test migration hooks are named only in test files, the guard's test helpers and the test kit, and no test builds its own copy of the agent's error map or the host's service manager; it calls the ones the engine wires.

Beside these, `make deadcode` (in `make ci` and the CI lint job) fails a function that neither `cmd/basalt` nor the public API under `pkg/` reaches, on linux and darwin, unless `scripts/deadcode-allowlist.txt` lists it; that list only shrinks.

## The agent domain is store-neutral

The agent's use cases (`internal/agent`, the root package) work on any store: today Postgres, later stores that do not speak SQL. They reach the store through one `agent.StoreSet` that `internal/app` builds for the store's kind, and the types its ports are written in live in `internal/core/agentstore`. A held write goes to the approval domain through the `Approvals` port in one call (`Hold`), which passes the request on to the approval's store.

- The service passes a request (`agentstore.Request`) on and records it, and never reads its text. Checking it, the texts of its refusals and the store's resource names belong to the store's `Language` (for SQL, `internal/agent/out/sqllang`). `sqllang` stays in the agent domain's `out/`: only the agent domain, its Postgres catalog adapter and the wiring use it, and a package moves to `internal/platform` only when a second domain imports it.
- Resources and fields are opaque refs (`agentstore.ResourceRef`, `FieldRef`, the same types as `action.ResourceRef` and `action.FieldRef`) the store makes up; the service compares them, never parses them. A read's result columns and row versions carry them too (`action.Column.Ref`, `action.RowVersion.Resource`), filled by the store's adapter, so the PII observer and the ledger take them as the reader wrote them. The store fills describe's content; the service decides what is hidden: a field the agent cannot read or that is classed SECRET, and every identity, feature and expression that touches one.
- The tools the agent is served come from the store's `Family`, and the service may read the store's `Capabilities`; it never switches on the kind.

`TestAgentDomainIsStoreNeutral` (`internal/testkit/archtest`) holds the root package's non-test files to it, as its siblings are held: no direct import of `platform/postgres` (its statement check `pgstatement`, query port `sqlport` and the pgx bridge `pgquerier` included), the Postgres parser, the pgx packages or squirrel; no `guidance.LedgerCode`, `StoreDetail`, `StoreError` or `TimedOut`, no `guardmodel.Code*`, `Detail*` or `UnpickedGrantsDetail`, and no `action.StoreError`, matched through the file's imports; no `$1`-style placeholder, `pg_` name or SQLSTATE-shaped code in a string; and no identifier with `SQLState`, `OID`, `Attnum` or `pg_`. It fails when it scans no file. Its allowlist is empty. `TestStoreNeutralDomainsLinkNoStorePackage` checks its imports through every other package too (see the PII domain below). `TestDocumentStoreRunsTheAgentThroughThePorts` and the describe tests next to it run the service over an in-memory document store with a JSON filter language, through the ports only.

To add a store:

1. Name its kind in `core/action`, and the `Family` it belongs to in `internal/app` (`storeFamily`). A family that is not SQL is a new `Family` in `core/agentstore`, and its tools are a contract change first, then `internal/agent/in/agentmcp`.
2. Write its adapters: the `Language` (check a request, the refusal and step texts, resource names), `Data` (read, write, the approved write, limits), `Catalog` (resources, one resource's `agentstore.Detail`, search, the structure lines), its `Ledger`, and its PII `Classes`; `Visibility` only when the store can hide items from the agent.
3. Serve its held writes through the approval domain's store ports (see below).
4. Build the `StoreSet` for the kind in `internal/app`. Change nothing in `internal/agent`: a change there that only one store needs belongs in that store's adapter.

## The approval domain is store-neutral

The approval's use cases (`internal/approval`, the root package, and its tools in `internal/approval/in/approvalmcp`) work on any store the same way. They reach the store through one `approval.StoreSet` that `internal/app` builds (`approvalStoreSet`), with three ports: `Records` reads the ledger of the agent's held writes, `Holds` is the agent's side (preview a write, hold it) and `Proofs` is the person's side (submit a signed approval, reveal a held write's hidden rows in one call).

- The service passes the held request on unread: to the store's preview and hold as the agent sent it, and on a reveal as the binding carries it (`approvalstore.HeldRun`). It never parses a statement, and next steps name the request's arguments the way the store family's tools do (`agentstore.RequestArgs`), never `sql`. `list_pending` answers `request.kind` from the held write.
- The service decides on the store's typed refusals (`approvalstore.ApprovalRefusalError` and its `ApprovalReason`), never on a store's error codes or texts. Each store's adapter maps its own answers to a reason per call (for Postgres, `internal/platform/postgres/store/approvals.go`). A hold's refusal the agent records comes as a `HoldRefusalError`, and the store marks an error of its preview run as `approvalstore.PreviewFailedError`.
- The hold's own rules (no rows now, `guardmodel.MaxHeldLinesBytes`) are Basalt's, checked by the service on the preview's lines; which fields a write binds is the store's.
- The store checks the person's signature itself: the wiring refuses a store whose `Capabilities` lack `InStoreSignatureCheck`, and the service refuses a set with a nil port (`TestNewServiceRefusesAStoreWithoutSignatureCheck`, `TestNewRefusesAStoreSetWithANilPort`).

`TestApprovalDomainIsStoreNeutral` (`internal/testkit/archtest`) holds the root package's non-test files to it, and `TestStoreNeutralInboundAdapters` its `in/` packages: no direct import of `platform/postgres` (its statement check `pgstatement`, query port `sqlport` and the pgx bridge `pgquerier` included), the Postgres parser, the pgx packages or squirrel; no `guidance.LedgerCode`, `StoreDetail` or `StoreError`, no `guardmodel.Code*`, `*Refused`, `Reveal*`, `Detail*` or `UnpickedGrantsDetail`, no `approval.RequestSQL` and no `action.StoreError`, matched by exact name through the file's imports (so `guidance.CodeStoreError`, the answer for a write that changes no rows now, and `guardmodel.MaxHeldLinesBytes` stay); no identifier with `SQLState`, `OID` or `pg_`; and no `pg_` or the literal `"sql"` in a string. Its allowlist is empty. `TestStoreNeutralDomainsLinkNoStorePackage` checks its imports through every other package too (see the PII domain below). `TestApprovalStoreRuleCatchesViolations` proves each ban.

To add a store to approvals: write its `Records`, `Holds` and `Proofs` adapters, mapping its answers to the approval reasons per call, its family's `RequestArgs`, and build its `StoreSet` in `internal/app`. Change nothing in `internal/approval`.

## The revert domain is store-neutral

The revert's use cases (`internal/revert`, the root package) work on any store the same way. They reach the store through one `revert.StoreSet` that `internal/app` builds for the store's kind (`revertStoreSet`), with three ports: `Records` reads the ledger of the agent's reverts, `Undo` is the agent's side (preview, prepare, reset, apply a batch of a signed plan), and `Proofs` is the person's side (apply, rescope, reject, reveal). The set carries the store's `Limits`; a prepare runs under the store's own time limit.

- The service decides on the store's typed refusals (`revertstore.RevertRefusalError` and its `RevertReason`), never on a store's error codes or texts. Each store's adapter maps its own answers to a reason per call (for Postgres, `internal/platform/postgres/store/revert.go`). The refusal's `Detail` is the store's text, shown verbatim where the answer shows what the store said, and `StoreCode` is the store's own code, passed on as it is.
- A revert line keeps its row values as the store wrote them in the signed text; what the agent is shown goes through the store set's `ShowValues` (for Postgres, `wiretime.JSON`: a timestamptz as RFC 3339 UTC), wired in `internal/app`. The store's own reads hand back the signed text unchanged.
- Resource names are the store's: the service passes the agent's `resources` on as written, and the store checks their form and that the agent wrote them (`FILTER_NAME`, `FILTER`).
- What the person signs is the same for every store: the binding text, the revert lines, `rowsHash` and a batched plan's `sampleHash` (`internal/core/revert`, `approval.RowsHash`). The store checks the person's signature itself: the wiring refuses a store whose `Capabilities` lack `InStoreSignatureCheck` (`TestNewServiceRefusesAStoreWithoutSignatureCheck`).

`TestRevertDomainIsStoreNeutral` (`internal/testkit/archtest`) holds the root package's non-test files to it: no direct import of `platform/postgres` (its statement check `pgstatement`, query port `sqlport` and the pgx bridge `pgquerier` included), the Postgres parser, the pgx packages or squirrel; no `guidance.LedgerCode`, `StoreDetail` or `TimedOut`, no `guardmodel.Code*`, `Scope*`, `*Refused`, `Detail*` or `UnpickedGrantsDetail`, and no `action.StoreError`, matched through the file's imports; no identifier with `SQLState`, `OID`, `xmin` or `pg_`, and no `pg_`, `xmin` or SQLSTATE-shaped code (five digits or capitals starting with a digit, such as `57014`, as a word) in a string. Its allowlist is empty. `TestStoreNeutralDomainsLinkNoStorePackage` checks its imports through every other package too (see the PII domain below). `TestObjectStoreRevertsARunThroughThePorts`, `TestObjectStoreAppliesABatchedPlanThroughThePorts` and `TestObjectStoreRefusalsGiveThePostgresAnswers` (`internal/revert`) run the service over an in-memory versioned object store, through the MCP tools and the person's page: resources named `namespace/collection`, the store's own codes, a batched plan of more than 1000 lines, and the same answers the Postgres store's refusals give.

To add a store to reverts: write its `Records`, `Undo` and `Proofs` adapters, mapping its answers to the revert reasons per call, and build its `StoreSet` with its `Limits` in `internal/app`. Change nothing in `internal/revert`.

## The PII domain is store-neutral

The PII use cases (`internal/pii`, the root package: the class map, the observer, the dictionary scan, the classifier and the hourly check) work on any store the same way. The types its ports are written in live in `internal/core/piistore`, with the field and resource refs (`FieldRef`, `ResourceRef`) from `internal/core/agentstore`; for Postgres the adapter is `internal/platform/postgres/pgpii`.

- `Classes` reads one agent's field classes and the marks they were loaded with, the fields that need a person, and the resource that holds a field. The map's loads, its reload once per unknown resource per tick and its warnings stay in the domain, keyed by the store's opaque `FieldRef` and `ResourceRef`; an empty ref is a computed value and has no class.
- `Fields` reads one resource's IDENTIFIER fields for the scan, page by page. How to page (a key, a row position, one pass), the statement timeout and the store's error codes are the adapter's: it fails a resource the scan should skip with `piistore.ErrUnreadable` or `piistore.ErrTooSlow`. It hands a JSON value as `json.RawMessage` and any other as text, so the scan and the observer give the dictionary the same text.
- The classifier works on a field's `Kind` (Basalt's word for how its values are treated), never on the store's type name. Every adapter maps a type it cannot place, or a field with mixed types, to `KindText`, so it is sampled. The sampler is the store's; setup gets it through its `Backend`.

`TestPIIDomainIsStoreNeutral` (`internal/testkit/archtest`) holds the root package's non-test files to it: no direct import of `platform/postgres` (its statement check `pgstatement`, query port `sqlport` and the pgx bridge `pgquerier` included), the Postgres parser, the pgx packages or squirrel; no identifier with `OID`, `Attnum`, `SQLState`, `relkind`, `ctid` or `pg_`; and no `pg_`, `basalt_meta`, `$1`-style placeholder or SQLSTATE-shaped code in a string. Its allowlist is empty.

`internal/core/guardmodel` is Basalt's vocabulary (names, labels, outcomes, limits, events). The Postgres guard's error codes and refusal details (`Code*`, `Scope*`, the `Revert*` and `Reveal*` details, the setup refusal reasons) live with the guard adapter in `internal/platform/postgres/guard/codes.go`; the Postgres store maps them to `internal/core/action`'s codes and to the typed reasons in `internal/core/approvalstore` and `internal/core/revertstore`, which the domains read. The plugin approval details (`DetailUnknownAgent`, `DetailTooManyPending`, `DetailApprovalNotFound`, `DetailApprovalCancelled`, `DetailAlreadyApproved`) live there too, mapped to the plugin's typed answers (see the plugin domain below). One set of details stays in `guardmodel` until its reader stops matching it: `UnpickedGrantsDetail` (the setup page).

`TestActionTypesAreStoreNeutral` holds `internal/core/action`, the ledger types every domain shares, and `internal/core/approvalstore` and `internal/core/revertstore`, the types the approval's and the revert's store ports speak, to the same rule: no store import, no identifier with `OID`, `Attnum` or `pg_`, and no `pg_` in a string.

A store-neutral domain's store ports speak its own store types package (`core/agentstore`, `core/piistore`, `core/approvalstore`, `core/revertstore`, or `core/pluginmodel` for the plugin host) and `core/action`, never another domain's store types. `TestStorePortsSpeakOneStoreTypesPackage` fails an exported interface method in a domain root whose signature names another domain's store types package; its baseline (`internal/testkit/archtest/storeports_baseline.txt`) is empty and stays registered, so a new case fails.

`TestStoreNeutralInboundAdapters` holds every inbound adapter of the agent, approval, revert, PII and plugin domains (each package under `internal/<domain>/in`, read from the tree) to its domain's rule; its allowlist holds the two statement length limits in the agent tools' argument tags. `TestStoreNeutralDomainsLinkNoStorePackage` runs `go list -deps` for `internal/agent`, `internal/revert`, `internal/pii`, `internal/approval`, `internal/core/action`, `internal/core/approvalstore`, `internal/core/revertstore`, `internal/plugin`, `internal/links`, `internal/status`, `internal/ledger` and those inbound adapters on linux and darwin and fails when one of those store packages is among their imports at any depth, naming the import chain. Its allowlists are empty: SQL helpers that only a Postgres adapter calls live beside it in `internal/platform/postgres` (the ledger's keyset paging, the large-value SQL in `pglargevalue`, the timestamptz rewrite in `wiretime`, the query port `sqlport` and the pgx bridge `pgquerier`), never in a shared `lib` or `core` package the domains import. `internal/core/largevalue` keeps only the contract's rules for large values (the caps, a value's cost, the marker's entry and the CLI's summaries); an inbound adapter that holds a pgx handle (the setup page, the CLI) declares the pgx querier type itself and has its backend wrap the handle, since it may not import an outbound package.

To add a store to PII: write its `Classes` and `Fields` adapters and its sampler, mapping its types to a `Kind` and its errors to the two skip errors, and wire them in `internal/app` and setup's backend. Change nothing in `internal/pii`.

## The plugin domain is store-neutral

The plugin host (`internal/plugin`, the root package) records plugins, opens and reads plugin approvals and feeds plugins from each agent's ledger through one `Guard` port that `internal/app` hands over in `Ports` (for Postgres, `internal/platform/postgres/pluginledger`), and relays the person's signed plugin approval through the agent's store (`PluginApprovalStore`; for Postgres, `internal/platform/postgres/store`).

- The host decides on the store's typed answers, never on a store's error codes, the guard's codes or details, or its texts. An error the store answered is a `pluginmodel.StoreError` whose `StoreReason` the adapter maps per call (a guard missing or too old, the guard's refusal, a full approval queue, an unknown agent, any other answer), with the store's own code and message passed on as they are; an error the store did not answer stays the driver's (`Guard.NoAnswer`). A signed plugin approval the store refused is a `pluginmodel.ApprovalRefusalError` with its `ApprovalReason` (expired, already approved, cancelled, not found, passkey revoked, bad signature), mapped in `internal/platform/postgres/store/approvals.go`.
- The feed's events name the store's kind as the port gives it (`Guard.Kind`), never a constant.
- The ledger record's bounds are Basalt's: a version of at most 64 bytes and a detail of at most 4 KiB written by the text rules, which the Postgres guard measures as its `jsonb` text (the same layout).

`TestPluginDomainIsStoreNeutral` (`internal/testkit/archtest`) holds the root package's non-test files to it: no direct import of `platform/postgres`, the Postgres parser, the pgx packages or squirrel; no `guidance.LedgerCode`, `StoreDetail`, `StoreError` or `TimedOut`, no `guardmodel.Code*`, `Scope*`, `Detail*` or `UnpickedGrantsDetail`, and no `action.StoreError` or `action.StorePostgres`, matched through the file's imports; no identifier with `SQLState`, `jsonb`, `OID` or `pg_`; and no `pg_`, `SQLSTATE`, `jsonb`, SQLSTATE-shaped code or guard code (`BS007`) in a string. Its allowlist holds two strings that only look like a code (a memory bound and Go's time layout), each with its reason. `TestStoreNeutralDomainsLinkNoStorePackage` checks its imports through every other package too (see the PII domain above). `TestPluginStoreRuleCatchesViolations` proves each ban.

To add a store to plugins: write its `Guard` adapter, mapping its answers to the store reasons per call, and its plugin approval refusals in the store's adapter; change nothing in `internal/plugin`.

## Only the store's adapters speak Postgres

Three rules in `internal/testkit/archtest` hold the whole module, not one domain, to it. All read every non-test Go file.

- **No pgx outside the store's adapters** (`TestNoPgxOutsideTheStoreAdapters`): only `internal/platform/postgres`, `internal/setup`, `pkg/setup`, `internal/handoff`, `internal/app` and `internal/testkit` import `github.com/jackc/pgx` (its `pgconn` and `pgtype` included) or the old `github.com/jackc/pgconn`. No other non-test file imports them, and the test has no allowlist.
- **No SQLSTATE outside the store's adapters** (`TestNoSQLStateOutsideTheStoreAdapters`): outside `internal/platform/postgres`, `internal/setup`, `pkg/setup`, `internal/handoff` and `internal/testkit`, no string is a SQLSTATE used as a code: five digits or capitals with at least one digit (`42P01`, `57014`, `BS007`) next to a name that says code or state (the key it is the value of, the operand it is compared with, the switch it is a case value of, the name it is declared or assigned to, the call it is an argument of), or after the word SQLSTATE in a sentence. A code with no such name near it is not caught; review is the guard there. A domain decides on the typed errors its store's adapter maps the codes to. `TestStoreBoundRulesCatchViolations` proves both rules on a fixture.
- **The Postgres statement check stays in the Postgres adapter** (`TestPgStatementStaysInThePostgresAdapter`): only the Postgres store (`internal/platform/postgres/store`) imports `internal/platform/postgres/pgstatement` (it parses an agent statement and refuses what the policy does not allow), and only packages under `internal/platform/postgres` import the Postgres parser (`github.com/pganalyze/pg_query_go`, `github.com/wasilibs/go-pgquery`); test files may import the check. Another store checks its statements with its own parser behind `agent.Language`. `pgstatement` itself stays pure, as core does: it imports only the standard library, `internal/lib`, `internal/core`, the parser and protobuf, so it reaches no driver or adapter through another package; no import core may not make (the parser aside), no dot-import, and no `time.Now`, `time.Since` or `time.Until`, so its tests need no database. `TestPgStatementRuleCatchesViolations` proves it on a fixture.

## One store runs every domain

`internal/testkit/storeproof` (tests only) runs the agent, approval, revert and PII domains on one in-memory store that is not Postgres, wired as `internal/app` wires them but with the store's own ports: kind `MEMORY`, requests that are JSON filters (the `DOCUMENT` family), resources named `namespace/collection`, fields named by refs in the store's path syntax (`customers#contact.email`) and error codes in the store's own words. One flow reads, writes, has a write held, lists it with `list_pending`, takes the person's page to the store's signature check, and reverts a run and a batched plan of more than 1000 lines; the query and write use cases are called directly, since `agentmcp` serves those tools only for the SQL family. After the flow, one subtest each checks that the request text reaches every port byte for byte (the store's language is the only parser, and the import guards keep the domains from a store's), that the kind is `MEMORY`, that no resource name is `schema.table`, and that next steps name the family's argument (`q`), never `sql`. `TestMemoryStoreRefusalsGiveThePostgresAnswers` checks six refusals (a read's time limit, a revert's resource name, resource, run and time limit, and a signature the store does not accept) against the Postgres adapter's own mapping of the guard's answers (`MapError`, `PrepareError`): the same code, reason, steps and person's message, with the store's own text and code; `TestMemoryStoreCodesAreNotSQLStates` checks the codes. The PII tests drive the scan, the class map, the observer on a read and on a write's returned rows, the classifier and the hourly check through the same store; the store calls the observer for a write's returned rows itself, standing in for the Postgres adapter's hook.

The proof pins where a second family still stops: `core/approval.ParseBinding` reads only `request.kind` `SQL`, so the page's check, the reveal, the approval's receipt and the apply refuse a held write of another family before the store is asked. Not tested by it: the wire schemas' store kind enums, which list only `POSTGRES` (describe, run_history, the approval and revert bindings and lines, the plugin feed), and the plugin feed, which is internal to `internal/plugin`. The domains' own fake stores (`internal/agent`, `internal/revert`) stay: they test their domain's edge cases (describe's hiding and fail-closed answers, the refusal table, inserts, deletes and a taken key) where the shared store tests the flow across domains.

## Core

`internal/core` holds code that is pure: it does no I/O. It has three kinds of package.

- **decision**: a safety decision: it says what is allowed, held or refused, whether an approval or revert is valid, what its scope or plan is, whether a passkey signature verifies, or what class a piece of PII is. Services, core, `internal/config` and `internal/app` (which wires everything) call a decision's functions; adapters, `web`, `cmd` and `pkg` do not. The one exception in `pkg`: `pkg/trustpin` forwards `trustpin.Check` and `trustpin.Approved`, because another program's service runs the same pin check as the engine's (`pkgDecisionForwards`; any other call fails, and so does a listed one that is gone). The test checks package-level functions only; methods on a decision's types are left to review. Any package may use a decision's types and constants, and call the functions the register lists as codec functions.
- **types**: a type that a port is written in, or a rule used by two or more callers. Anyone may import it.
- **codec**: the code for a format written down in `api/`. Anyone may import it.

Core stays pure. A package in `internal/core` does not import `os`, `io/fs`, `path/filepath`, `net` (`net/url` is fine), `net/http`, `os/exec`, `syscall`, `io/ioutil`, `math/rand`, `crypto/rand`, a database driver or the Postgres parser, does not dot-import, and does not call `time.Now`, `time.Since`, `time.Until` or `os.Getenv`. The exceptions are key and salt generation in the codecs `channel` and `setupcode`, which may import `crypto/rand`, `setupcode`'s database address, which may import `net` for `net.JoinHostPort` only, and `trustprofile`, which may import `net` for `net.ParseIP` only (an exact-address match entry) and `io/fs` for `fs.FS`, `fs.ReadDir` and `fs.ReadFile` only (`LoadFS` reads the profiles of the `fs.FS` its caller gives); the register below records them.

## Where does this code go

1. Does it run a use case, in steps (check, call a port, record, answer)? Put it in the service that needs it, in `internal/<domain>`.
2. Does it read or write Postgres, a file, the network or the OS? It is an outbound adapter. The service declares the port; the adapter implements it: in `internal/<domain>/out/...` when one domain uses it, in `internal/platform/...` when several do. Postgres is the exception: every Postgres adapter lives under `internal/platform/postgres`, whichever domains use it, so the Postgres store stays one layer. `agentcatalog` (agent), `pgpii` (PII), `pluginledger` (plugin) and `setupstore` (setup) each serve one domain and sit there for that reason.
3. Does it turn a request from outside (an MCP call, an HTTP request, a page) into a call on one service? It is an inbound adapter in `internal/<domain>/in/...`, or in an inbound `internal/platform` package when it serves every domain (the MCP server, the page server, the shim, the CLI core).
4. Does it create adapters and connect them to services, or choose which command runs? That is `internal/app`, and `pkg/setup` for a program that calls it directly. Nowhere else.
5. Is it a helper that knows nothing about BasaltDB (a browser opener, a time format)? `internal/lib`.
6. Is it a fake or fixture shared by tests? `internal/testkit`.
7. Is it needed by code in another repo? `pkg/`, and only that.

New code starts in the service that needs it. It moves to `internal/core` only if it is pure and one of these holds:

1. it is a safety decision;
2. it is a type a port is written in, or a rule used by two or more callers;
3. it is the codec for a format in `api/`.

A new core package adds a row to the register below, and the test fails until it does.

## Core register

Every package directly under `internal/core` has one row: its area, its kind, the rule above that admitted it (1, 2 or 3), the standard-library packages beyond the pure set that it may import, and its codec functions.

A codec function is a function of a decision package that only encodes, decodes, parses or checks the format of its input. Any layer may call it, because it decides nothing. List a function only if it is that: one that decides allowed, held, refused, valid, a scope or a plan stays a decision. Only a decision package has the column filled. The test fails if a listed function does not exist.

| Package | Area | Kind | Admitted by | Extra imports | Codec functions |
|---|---|---|---|---|---|
| `approval` | approvals | decision | 1 | - | `DecodeResponse`, `DecodePluginResponse`, `CheckTexts` |
| `revert` | reverts | decision | 1 | - | `ParseBinding`, `DecodeResponse` |
| `passkey` | approvals and reverts | decision | 1 | - | `PublicKeyFromXY`, `CheckCode` |
| `pii` | PII handling | decision | 1 | - | `CheckDictionarySize`, `OpenDictionary`, `NewKeys` |
| `chainpin` | ledger | decision | 1 | - | `CheckName` |
| `action` | ledger | types | 2 | - | - |
| `budget` | SQL | types | 2 | - | - |
| `guardmodel` | ledger | types | 2 | - | - |
| `pluginmodel` | plugin | types | 2 | - | - |
| `connecthandoff` | setup handoff | types | 2 | - | - |
| `channel` | Vault channel | codec | 3 | `crypto/rand` | - |
| `links` | links | codec | 3 | - | - |
| `linkcodec` | links | codec | 3 | - | - |
| `textrule` | signed texts | codec | 3 | - | - |
| `setupcode` | setup | codec | 3 | `crypto/rand`, `net` | - |
| `pluginproto` | plugins | codec | 3 | - | - |
| `largevalue` | large values | codec | 3 | - | - |
| `relaygrant` | database relay | codec | 3 | - | - |
| `controlplane` | trusted hosts | types | 2 | - | - |
| `toolresult` | agent | types | 2 | - | - |
| `servicespec` | engine service | types | 2 | - | - |
| `bothostspec` | recognised bot computer | types | 2 | - | - |
| `guidance` | agent | types | 2 | - | - |
| `agentstore` | agent | types | 2 | - | - |
| `piistore` | PII | types | 2 | - | - |
| `approvalstore` | approvals | types | 2 | - | - |
| `revertstore` | reverts | types | 2 | - | - |
| `trustprofile` | database certificates | types | 2 | `io/fs`, `net` | - |
| `trustpin` | database certificates | decision | 1 | - | `Name`, `IssuerOf`, `SubjectOf`, `ValidSHA256` |

## Known violations

The code does not meet every rule yet. `internal/testkit/archtest/baseline/` lists what is left of the layer rules, one file per importing package; the other checks keep theirs in `serviceio_calls_baseline.txt`, `serviceio_handles_baseline.txt`, `shape_baseline.txt`, `storeports_baseline.txt` and `pkg_imports_allowlist.txt` beside it, in `scripts/deadcode-allowlist.txt`, or in the test's own source. A violation that is not listed fails the test, and so does a listed one that no longer exists: remove the line when you fix it, or run `go test ./internal/testkit/archtest -update`, which removes the fixed lines and never adds one. The baseline only shrinks: CI fails a pull request that adds a line to a baseline its base branch already has (`scripts/baseline-shrink.sh`, which reads the baselines from `scripts/shrink-only.txt`). A change that moves a package lists the move in `scripts/baseline-renames.txt` (`old/pkg<TAB>new/pkg`); the check rewrites the base's baseline paths, file names and lines through it before comparing, and refuses a move unless the old package is gone and the new one is new. The package moves are removed once they are on master.

A baseline that `scripts/shrink-only.txt` registers is never deleted, only emptied: an emptied file stays as an empty file, and a registered directory keeps an empty `.gitkeep` (`-update` never removes it), so the check fails when a registered baseline is gone. Lines are weighed by their `(N times)` count (N of 2 or more; any other count fails), so lowering a count passes and raising one fails. A new baseline may not hold a line that a registered baseline already has, with or without its declaration and count, unless `scripts/baseline-renames.txt` declares it new with `new<TAB>path/to/baseline.txt` so a reviewer sees it; even then, each such line must keep its full weight in the registered baselines, so a check that overlaps another passes and moving an emptied baseline's lines into a declared one fails. An archtest baseline or allowlist must be named `*baseline*.txt` or `*allowlist*.txt`, or live in a `*baseline*` or `*allowlist*` directory, and every such file under `internal/testkit/archtest` must be registered in `scripts/shrink-only.txt`. A pull request that lowers a line's count in a registered baseline and declares a new baseline holding the same line fails, because the line no longer keeps its full weight on the registered side: lower the count in one pull request and add the new check in another. Lines are compared as archtest reads them, trimmed at both ends. To rename or merge baseline files, list each one in `scripts/baseline-renames.txt` as a file pair, `old/path.txt<TAB>new/path.txt`. Each old file may appear in one pair only and must be gone, and the new file must be new and registered. Each new line must match a line of the old files, either as it is or with its declaration removed when the old line has no declaration, and it may not count for more than the old lines it matches. A file pair that is on the base is skipped, so it can stay in the file. It becomes stale once its new file is renamed again; delete it then.

## Where is a feature

### Reverts

| Step | Where |
|---|---|
| MCP tools `request_revert`, `preview_revert`, `revert_plan`, `apply_revert_batch` | `internal/revert/in/revertmcp/tools.go`; the use case in `internal/revert/service.go`, `rescope.go` |
| Next steps for the agent | `internal/revert/steps.go` |
| Revert code and authorisation line | `internal/core/revert` |
| Passkey signature check, inside Postgres | `internal/platform/postgres/guard/schema/005_approvals.sql` (`_verify_assertion`) |
| Revert SQL, verified inside Postgres | `internal/platform/postgres/guard/revert.go`, `rescope.go`, `schema/006_reverts.sql` |
| Ledger side of a revert | `internal/platform/postgres/ledger/reverts.go` |
| The person's page | `internal/platform/pageserver/pages.go`, `internal/revert/in/revertpage` |

### Approvals

| Step | Where |
|---|---|
| A write is held; the agent is told how to wait | `internal/agent/write_hold.go`, `internal/approval/flow.go`, `pending.go`, `internal/links/deliver.go` |
| MCP tool `list_pending` | `internal/approval/in/approvalmcp/tools.go` |
| Approval code and the line the person signs | `internal/core/approval` |
| Passkey signature check, inside Postgres | `internal/platform/postgres/guard/schema/005_approvals.sql` (`_verify_assertion`) |
| Approval SQL, verified inside Postgres | `internal/platform/postgres/guard/approval.go`, `schema/005_approvals.sql` |
| Ledger side | `internal/platform/postgres/ledger/approvals.go` |
| The person's page | `internal/platform/pageserver/pages.go`, `internal/approval/in/approvalpage` |
| Plugin approvals | `internal/plugin/approvals.go`, `internal/core/approval/plugin.go` |
