<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ssojet.com/images/logo-white.png">
    <source media="(prefers-color-scheme: light)" srcset="https://ssojet.com/images/logo-black.png">
    <img alt="SSOJet" src="https://ssojet.com/images/logo-black.png" width="220">
  </picture>

# @ssojet/server-js

**Framework-agnostic OpenID Connect (OIDC) SDK for JavaScript runtimes**

Build secure authentication flows with OpenID Connect, PKCE, encrypted sessions, JWT verification, and automatic token refresh.

<p>
<a href="https://www.npmjs.com/package/@ssojet/server-js"><img src="https://img.shields.io/npm/v/@ssojet/server-js.svg"></a>
<a href="https://www.npmjs.com/package/@ssojet/server-js"><img src="https://img.shields.io/npm/dm/@ssojet/server-js.svg"></a>
<a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
</p>

📚 Documentation: https://ssojet.com/docs

</div>

---

## Overview

`@ssojet/server-js` is the core authentication engine that powers the official SSOJet SDKs.

It implements the complete **OpenID Connect Authorization Code Flow with PKCE**, including:

- OpenID Connect (OIDC)
- OAuth 2.0 Authorization Code Flow
- PKCE
- ID Token Verification
- JWKS Validation
- Session Encryption
- Automatic Access Token Refresh

Built entirely on Web Standards (`fetch`, Web Crypto, `Request`, `Response`) with **zero Node.js-specific APIs**, the same code runs on:

- Node.js
- Bun
- Deno
- Cloudflare Workers
- Vercel Edge

---

# Features

- 🔐 OpenID Connect Authentication
- 🔑 OAuth 2.0 Authorization Code Flow
- 🛡 PKCE Support
- ✅ JWT / ID Token Verification
- 🔄 Automatic Token Refresh
- 🍪 Encrypted Session Cookies
- ⚡ Edge Runtime Compatible
- 🌍 Web Standard APIs
- 📦 TypeScript First
- 🚀 Zero Framework Dependencies

---

# When should I use this package?

Use this package if you're building your own authentication integration or framework adapter.

Examples include:

- Custom authentication middleware
- Express middleware
- Fastify plugin
- Next.js authentication
- Hono middleware
- Cloudflare Workers
- Edge runtimes

If you're using Hono, we recommend:

**@ssojet/hono**

which provides middleware built on top of this SDK.

---

# Installation

```bash
npm install @ssojet/server-js
```

---

# Quick Start

```ts
import { SSOJetClient } from "@ssojet/server-js";

const client = new SSOJetClient({
  domain: "your-tenant.auth.ssojet.com",
  clientId: process.env.SSOJET_CLIENT_ID!,
  clientSecret: process.env.SSOJET_CLIENT_SECRET!,
  appBaseUrl: "https://your-app.com",
  sessionSecrets: [process.env.SSOJET_SESSION_ENCRYPTION_KEY!],
});
```

Start login:

```ts
const { authorizationUrl, transactionCookie } =
  await client.startLogin({
    returnTo: "/dashboard",
  });
```

Handle callback:

```ts
const {
  session,
  sessionCookie,
  returnTo,
} = await client.handleCallback({
  code,
  state,
  transactionCookie,
});
```

Read session:

```ts
const session =
  await client.readSession(sessionCookie);
```

Refresh tokens:

```ts
const {
  accessToken,
  session: refreshedSession,
} = await client.getAccessToken(session);
```

Logout:

```ts
const { redirectTo } =
  await client.logout({
    returnTo: "/",
    idToken: session.idToken,
});
```

---

# Architecture

```
Browser
    │
    ▼
Framework Adapter
(Hono / Express / Fastify)
    │
    ▼
@ssojet/server-js
    │
    ▼
SSOJet Identity Platform
    │
    ▼
Okta • Microsoft Entra ID • Google Workspace • Auth0
```

---

# API

| Method | Description |
|---------|-------------|
| startLogin() | Starts Authorization Code Flow |
| handleCallback() | Validates callback and creates session |
| readSession() | Reads encrypted session |
| getAccessToken() | Returns valid access token |
| logout() | Ends session |

## Token issuer (`issuer`)

Almost every project leaves this unset: tokens are issued by
`https://<domain>/`. Set `issuer` to the exact `iss` your tokens carry only if
your project uses one of these:

| Project | `issuer` |
|---|---|
| The `/v1/` OIDC endpoints | `https://<domain>/v1/` (discovery is then read from `/v1/.well-known/openid-configuration`) |
| A custom token issuer, set in the SSOJet dashboard | that exact value (discovery is still read from the domain) |

```ts
new SSOJetClient({ ...config, issuer: 'https://acme.auth.ssojet.com/v1/' })
```

A token from any other issuer is always refused.

---

# Management API

`SSOJetManagement` calls the SSOJet Management API with a machine-to-machine application's credentials. **Server only:** it holds a client secret that can act on every tenant, so construct it only in server code, never in code bundled for a browser. It does not check where it runs, so nothing stops you: keeping it on the server is your responsibility. Never send its token, its client secret, an invitation URL, an admin portal token or a webhook secret to a browser.

```ts
import { SSOJetManagement } from '@ssojet/server-js'

const management = new SSOJetManagement({
  clientId: process.env.SSOJET_MANAGEMENT_CLIENT_ID!,
  clientSecret: process.env.SSOJET_MANAGEMENT_CLIENT_SECRET!,
})

// Always check the signed-in user may manage the organization first:
// a management token can act on every organization in the project.
if (!(await management.isTenantAdmin(tenantId, user.sub))) throw new Error('forbidden')

const roles = await management.listRoles()
await management.inviteMember(tenantId, {
  invitee: { email: 'new.member@acme.com' },
  inviter: { email: user.email },
  roleIds: [roles.find((r) => r.name === 'member')!.id],
})

// Walk every user, one page at a time.
for await (const u of management.iterateUsers({ search: 'acme.com', searchField: 'email' })) {
  console.log(u.id, u.email)
}
```

| Area | Methods |
|---|---|
| Users | `listUsers`, `iterateUsers`, `getUser`, `createUser`, `updateUser`, `deleteUser`, `listUserTenants`, `listUserRoles`, `listUserPermissions`, `assignUserRoles`, `listUserAuthenticationMethods`, `listUserAuditLogs` |
| Organizations (tenants) | `listTenants`, `getTenant`, `createTenant`, `updateTenant`, `deleteTenant` |
| Members | `listMembers`, `addMembers`, `removeMembers`, `listMemberRoles`, `assignMemberRoles`, `getMemberRoles`, `isTenantAdmin` |
| Invitations | `inviteMember`, `listInvitations`, `resendInvitation`, `revokeInvitation`, `acceptInvitation` |
| Roles | `listRoles`, `getRole`, `createRole`, `updateRole`, `deleteRole`, `assignRolePermissions` |
| Permissions | `listPermissions`, `getPermission`, `createPermission`, `updatePermission`, `deletePermission` |
| Directories (SCIM, read) | `listDirectories`, `getDirectory`, `listDirectoryUsers`, `getDirectoryUser`, `listDirectoryGroups`, `getDirectoryGroup` |
| IT admin portal | `createAdminSession`, `getAdminSession`, `deleteAdminSession`, `generatePortalLink` |
| Webhooks | `listWebhooks`, `createWebhook`, `updateWebhook`, `deleteWebhook`, `testWebhook` |
| Events | `listEvents`, `iterateEvents`, `getEvent`, `exportEvents` (CSV) |

**Token.** Fetched once, cached until a minute before it expires, shared by concurrent calls, and renewed once if the API rejects it.

**Retries (opt-in).** Off by default: a failed call throws at once, as in earlier releases. With `retry: { maxRetries: 2 }` (also `baseDelayMs`, `maxDelayMs`, `maxRetryAfterMs`), rate-limited calls (`429`, or SSOJet's `401` with error code `1030`) are retried with exponential backoff and jitter, honouring `Retry-After`. `5xx` answers and network failures are retried only for `GET`, `PUT` and `DELETE`; a `POST` is never repeated after one.

**Errors.** Failures throw `ManagementApiError` with `status`, `code` (SSOJet's `error`), `errorCode` and `errorDescription`, plus `rate_limited`, `last_owner`, `network_error` and `unexpected_response`. Errors never contain the token, the client secret or request headers.

**IDs.** SSOJet IDs are checked to be 24 hex characters before any request. Free-form IDs (event, directory user and group IDs) are percent-encoded, so no value can change the path or add query parameters.

Notes, from how the API behaves today:
- `updateUser`, `updateTenant` and `updateWebhook` read the current record first: SSOJet replaces the whole record on update, so the SDK sends back every field you did not change.
- `assignMemberRoles` replaces the member's roles. Prefer it to `assignUserRoles`, which takes a membership ID and role keys.
- `listUserRoles` and `listUserPermissions` throw `unexpected_response` while SSOJet answers those endpoints with the user's tenants; use `listMemberRoles(tenantId, userId)`.
- `createAdminSession` takes a duration like `2hour`, `1day` or `1week`. `generatePortalLink` returns the portal URL and a one-hour token.
- `listMembers` returns up to 50 members and `listDirectoryGroups` one page: the API does not page those lists yet.
- Directories never include the SCIM bearer tokens, only their expiry and state.

---

# Webhooks

Verify each delivery before acting on it. `verifyWebhook` checks the `webhook-id`, `webhook-timestamp` and `webhook-signature` headers ([Standard Webhooks](https://www.standardwebhooks.com)) against the endpoint's signing secret, rejects deliveries older than five minutes (`WEBHOOK_TOLERANCE_SECONDS`), and returns the parsed event. It uses Web Crypto, so it runs on Node, Workers, Deno and Bun.

Pass the **raw** body: a re-serialized JSON object does not match the signature.

```ts
import { verifyWebhook, WebhookVerificationError } from '@ssojet/server-js'

// Express: app.post('/webhooks/ssojet', express.raw({ type: 'application/json' }), ...)
app.post('/webhooks/ssojet', express.raw({ type: 'application/json' }), async (req, res) => {
  try {
    const event = await verifyWebhook({
      payload: req.body, // Buffer
      headers: req.headers,
      secret: process.env.SSOJET_WEBHOOK_SECRET!,
    })
    // Replay protection: skip ids you have already processed.
    if (await seen(req.header('webhook-id')!)) return res.sendStatus(200)
    await handle(event) // event.event, event.data, ...
    res.sendStatus(200)
  } catch (err) {
    if (err instanceof WebhookVerificationError) return res.status(400).send(err.reason)
    throw err
  }
})

// Fetch-style runtimes (Workers, Hono, Next.js route handlers):
const event = await verifyWebhook({
  payload: await request.text(),
  headers: request.headers,
  secret: env.SSOJET_WEBHOOK_SECRET,
})
```

`WebhookVerificationError.reason` is one of `missing_header`, `invalid_timestamp`, `timestamp_too_old`, `timestamp_in_future`, `no_matching_signature` or `invalid_payload`. The secret is the value shown in the SSOJet dashboard (or returned by `createWebhook`), used as is. A valid delivery can still be replayed within the tolerance window, and SSOJet retries failed deliveries with the same id: store each `webhook-id` you process and ignore repeats. The legacy `ssojet-signature` header is not checked.

---

# Security

The SDK automatically validates:

- State (CSRF)
- Nonce
- ID Token Signature
- JWT Claims
- JWKS Keys
- Token Expiration

All errors extend:

```
SSOJetError
```

with stable error codes.

---

# Supported Runtimes

| Runtime | Supported |
|----------|:---------:|
| Node.js | ✅ |
| Bun | ✅ |
| Deno | ✅ |
| Cloudflare Workers | ✅ |
| Vercel Edge | ✅ |

---

# Common Use Cases

- Enterprise Authentication
- OpenID Connect
- OAuth2
- API Authentication
- Multi-tenant SaaS
- Identity Providers
- B2B SaaS
- Session Management
- Edge Authentication

---

# Related SDKs

- @ssojet/hono
- JavaScript SDK
- React SDK
- Next.js SDK

---

# Contributing

Contributions are welcome.

Please open an issue before submitting large pull requests.

---

# Reporting Issues

Found a bug?

Please open an issue on GitHub.

Security issues should be reported privately.

---

# About SSOJet

SSOJet helps B2B SaaS companies add enterprise authentication without rebuilding their authentication stack.

Supported capabilities include:

- Enterprise SSO
- OpenID Connect
- SAML
- SCIM
- Directory Sync
- Organizations
- MFA
- Passkeys
- Social Login

Learn more:

https://ssojet.com

Documentation:

https://ssojet.com/docs

---

# License

MIT License
