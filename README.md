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

# Management API: organizations, members and invitations

`SSOJetManagement` calls the SSOJet Management API with a machine-to-machine application's credentials. **Server only:** never send its token, its client secret or an invitation URL to a browser.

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
  roleIds: [roles.find((r) => r.name === 'Member')!.id],
})
```

| Method | |
|---|---|
| `listTenants`, `getTenant`, `createTenant`, `listUserTenants` | Organizations (SSOJet calls them tenants) |
| `listMembers`, `addMembers`, `removeMembers` | Members, with their roles |
| `getMemberRoles`, `isTenantAdmin` | Authorization: active membership plus an owner or admin role, the rule SSOJet applies |
| `listRoles` | Role IDs for invitations |
| `inviteMember`, `listInvitations`, `resendInvitation`, `revokeInvitation` | Invitations; the email is sent by default |

The token is fetched once, cached until a minute before it expires, shared by concurrent calls, and renewed once if the API rejects it. IDs are validated before any request. Failures throw `ManagementApiError` with `status` and `code`, including `rate_limited`, `last_owner` (removing an organization's last owner) and `network_error`.

Notes:
- `listMembers` returns up to 50 members: the API does not page that list yet.
- `resendInvitation` sends a new link but keeps the original expiry. To renew an expired invitation, revoke it and invite again.
- Role changes are not included yet.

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
