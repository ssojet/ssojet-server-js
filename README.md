# @ssojet/server-js

**A framework-free OpenID Connect engine for [SSOJet](https://ssojet.com).** Built entirely on Web Standards (Web Crypto, `fetch`, `Request`/`Response`) with a single dependency (`jose`) and **zero `node:` imports** — it runs unmodified on Cloudflare Workers, Vercel Edge, Node.js, Bun, and Deno.

This is the engine underneath [`@ssojet/hono`](../hono). **If you use Hono, use that package instead** — it's five lines. Use `auth-core` directly only when you're building an adapter for another framework (Express, Fastify, Elysia, …) or a custom integration.

---

## Install

```bash
npm install @ssojet/server-js
```

`jose` is the only runtime dependency.

---

## What it does

`auth-core` implements the OpenID Connect **authorization-code flow with PKCE** and returns **plain data** — it never touches HTTP framework objects, cookies, or `process.env`. Your adapter decides how to read/write cookies and issue redirects; the engine does discovery, PKCE, token exchange, ID-token verification, session sealing, and refresh.

```ts
import { SSOJetClient } from '@ssojet/server-js'

const client = new SSOJetClient({
  domain: 'your-tenant.auth.ssojet.com',
  clientId: '...',
  clientSecret: '...',
  appBaseUrl: 'https://your-app.com',
  sessionSecrets: ['a-random-string-at-least-32-characters-long'],
})
```

### Starting a login

```ts
const { authorizationUrl, transactionCookie } = await client.startLogin({ returnTo: '/dashboard' })
// Your adapter: set `transactionCookie` as a short-lived cookie, then redirect to `authorizationUrl`.
```

### Handling the callback

```ts
const { session, sessionCookie, returnTo } = await client.handleCallback({
  code: '...',                    // from the callback query
  state: '...',                   // from the callback query
  transactionCookie: '...',       // the cookie you set in startLogin
})
// Your adapter: set `sessionCookie`, clear the transaction cookie, redirect to `returnTo`.
// Throws CallbackError / TokenError on any failure (forged state, bad token, expired transaction).
```

### Reading a session

```ts
const session = await client.readSession(sessionCookie)   // throws SessionError if invalid/foreign-tenant
session.user.sub
```

### Access tokens with refresh

```ts
const { accessToken, session, changed } = await client.getAccessToken(session)
// If `changed`, re-seal with client.sealSession(session) and rewrite the cookie.
```

### Logout

```ts
const { redirectTo, idpLogoutSupported } = await client.logout({ returnTo: '/', idToken: session.idToken })
// idpLogoutSupported is false until SSOJet advertises end_session_endpoint;
// the branch is driven by discovery at runtime, so it upgrades with no code change.
```

---

## Cookie helpers

For adapters that need to chunk large sessions across multiple cookies:

```ts
import { chunkValue, joinChunks, MAX_COOKIE_BYTES } from '@ssojet/server-js'
```

---

## Design guarantees

- **Edge-pure.** No `node:` imports, no `Buffer`, no `process`. All cryptography via `crypto.subtle`. A CI guard fails the build if a Node built-in reaches the bundle.
- **No ambient config.** Every value is passed in; the engine never reads an environment. Environment resolution belongs to the adapter (which is the only layer that knows whether it's on Workers or Node).
- **Security by construction.** PKCE S256, `state`/`nonce` validation, RS256 JWKS verification (issuer/audience/expiry/nonce), single-flight token refresh, AES-256-GCM session sealing with key rotation, and same-origin `returnTo` confinement.

---

## Errors

All errors extend `SSOJetError` (with a stable `.code`): `ConfigError`, `DiscoveryError`, `TokenError`, `SessionError`, `CallbackError`.

---

## License

MIT
