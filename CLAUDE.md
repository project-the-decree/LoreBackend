# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

LoreAdminServer is a proof-of-concept authentication and authorization service for the Lore VCS. It
implements two gRPC services the lore server/CLI call into (`epic_urc.UrcAuthApi` in
`Protos/auth_api.proto`, `ucs.auth.RebacApi` in `Protos/rebac_api.proto`), mints its own per-user RS256
JWTs (independent of any upstream IdP token), and serves a small Razor Pages admin UI for organizations,
users, repositories and permissions. It's a single ASP.NET Core project (`LoreAdminServer/`, target
`net10.0`, minimal hosting model - see `LoreAdminServer/Program.cs`) with no separate test project.

## Commands

```bash
dotnet build LoreAdminServer                 # build
dotnet run --project LoreAdminServer         # run (serves gRPC on GrpcPort, HTTP admin/login on HttpPort)
dotnet add LoreAdminServer package <Name>    # add a NuGet dependency
```

There are no automated tests in this repo and no configured linter - verify changes by building and,
for anything touching request handling or the admin UI, running the service and exercising it manually
(`/login`, `/admin`, or the gRPC APIs).

## Architecture

### Dual identity, one permission model

Users authenticate one of two ways, chosen at startup by whether `Lore:Oidc:ClientId` is set
(`Program.cs`, `oidcEnabled`):
- **Local**: username/password against the `users` table (`LoreStore`), admin dashboard behind Basic auth.
- **OIDC**: any compliant IdP (Microsoft Entra, Google, etc. - genuinely generic; `Login.cshtml.cs` reads
  standard claims like `sub`/`name`/`email` and lets the IdP dictate its own login UX). The dashboard
  gates on a configured admin claim/role instead of Basic auth.

Both paths converge on `LoreBackend.Database.User` and a flat permission-string model, not an enum:
`LoreStore.AllPerms = ["read", "write", "obliterate", "admin", "migrate"]`. Grants are
`ResourceGrant(resourceId, permissions[])` where `resourceId` is `urc-<repo-lore-id>` or the wildcard
`urc-*`.

For OIDC users, `LoreStore.ResourcesForUser` merges grants from **three independent sources** - understanding
all three matters before changing permission logic:
1. **ACL claim rules** (`Auth/AclEngine.cs` + `Server/AclConfig.cs`) - Horde-style: `AclEntry` matches an
   inbound claim and grants `AclProfile`s (reusable, `Extends`-able action bundles) scoped to resources.
2. **GCP IAM project membership** (`Auth/GcpIamService.cs`) - a `BackgroundService` that polls a configured
   GCP project's IAM policy and grants read/write/admin based on which of `Lore:GcpIam:AllowedRoles`
   (`ViewRoles`/`EditRoles`/`AdminRoles`, hierarchical) the user's email is directly bound to.
3. **Created-repo grants** (`LoreStore.CreatedRepoGrants`) - a user keeps access to repos they created as
   long as they're still in that repo's org.

`LoreStore.IsAdmin`/`IsInOrg` similarly check local DB state first, then fall back to OIDC claims/GCP
IAM. There are no `[Authorize]` attributes anywhere - all authorization is imperative (`RequireAdmin()`/
`RequireEditable()` in `Pages/Admin.cshtml.cs`, manual `IsAdmin()`/`IsInOrg()` calls in
`Auth/RebacService.cs`).

### Config: mostly a startup snapshot, with one live exception

Everything lives under the single `Lore` section of `appsettings.json`, bound once via
`builder.Services.Configure<LoreOptions>(...)` in `Program.cs`. Every consumer except one takes
`IOptions<LoreOptions>` and captures `.Value` in its constructor - **editing appsettings.*.json while the
process is running has no effect on them; a restart is required.** `Program.cs` also separately
re-reads a one-off `startupOptions` snapshot for decisions that must happen before DI exists (which
Kestrel cert to load, whether OIDC is enabled at all).

The one exception is `GcpIamService`, which uses `IOptionsMonitor<LoreOptions>` and re-reads
`Current.GcpIam` on every poll, so `Lore:GcpIam:*` edits (including enabling/disabling the feature
itself, or changing `ProjectId`/`CredentialsPath`) take effect within about a second, without a
restart - see the XML doc on that class for the mechanism (a change-version counter woken by
`IOptionsMonitor.OnChange`, plus lazy rebuild of the GCP client only when `CredentialsPath` changes).
If you add config that should hot-reload, follow that pattern rather than `IOptions<T>`.

### Two ways to get a Lore token

`Auth/TokenService.MintToken` is the only thing that issues the service's own JWTs (validated via
`/jwks.json`, which the lore server points at). Two credential types funnel into it through
`Auth/UrcAuthService`'s `Exchange*` RPCs:
- OIDC browser login (`Pages/Login.cshtml.cs`) → `SessionStore` (in-memory, code-based) → CLI polls
  `GetAuthSession` until authorized.
- API keys (`LoreStore.CreateApiKey`/`GetUserByApiKey`, SHA-256 hashed, managed from the same admin
  dashboard as OIDC identities) → `ExchangeAPIKeyForUserToken`, for non-interactive/CI logins.

### Persistence

`LoreStore` is the single data-access class - SQLite (`Lore:DatabasePath`, WAL mode), with schema created
inline in its constructor (`CREATE TABLE IF NOT EXISTS ...`) rather than migrations. Legacy single-org
user assignments (`users.org_id`) are migrated into the `user_orgs` join table on startup and the legacy
column is cleared, so `user_orgs` stays the sole source of truth.

### Protos

`Protos/auth_api.proto` and `Protos/rebac_api.proto` define the two gRPC service contracts consumed by
the lore server/CLI; C# stubs are generated at build time (`Grpc.Tools`, see the `<Protobuf>` items in
`LoreAdminServer.csproj`). Changing an RPC signature here is a breaking change for the lore server side
of this integration.
