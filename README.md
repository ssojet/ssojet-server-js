# @ssojet/server-js

> **The framework-free OpenID Connect engine for [SSOJet](https://ssojet.com) — edge-native, Web Standards only.**

[![npm](https://img.shields.io/npm/v/@ssojet/server-js?color=cb3837&logo=npm)](https://www.npmjs.com/package/@ssojet/server-js)
[![runtimes](https://img.shields.io/badge/runs%20on-Workers%20·%20Vercel%20Edge%20·%20Node%20·%20Bun%20·%20Deno-000?logo=cloudflare)](#runs-everywhere)
[![zero node: imports](https://img.shields.io/badge/node%3A%20imports-0-3fb950)](#design-guarantees)
[![license](https://img.shields.io/npm/l/@ssojet/server-js?color=blue)](https://opensource.org/licenses/MIT)

The OpenID Connect core that powers SSOJet's framework SDKs. It implements the **authorization-code flow with PKCE**, JWKS-verified ID tokens, encrypted sessions, and token refresh — as **plain data**, with no HTTP framework, no cookies, and no `process.env`. Built on Web Standards (Web Crypto, `fetch`) with a single dependency (`jose`) and **zero `node:` imports**, so it runs unmodified on every modern runtime.

📚 **[Documentation](https://ssojet.com/docs)** &nbsp;·&nbsp; 🌐 **[ssojet.com](https://ssojet.com)**

> 👉 **Using [Hono](https://hono.dev)? Reach for [`@ssojet/hono`](https://www.npmjs.com/package/@ssojet/hono) instead** — it's five lines. Use `@ssojet/server-js` directly only when building an adapter for another framework (Express, Fastify, Elysia, …) or a custom integration.

---

## Runs everywhere

| Cloudflare Workers | Vercel Edge | Node.js 18+ | Bun | Deno |
|:---:|:---:|:---:|:---:|:---:|
| ✅ | ✅ | ✅ | ✅ | ✅ |

One codebase, no per-runtime shims. All cryptography goes through `crypto.subtle`; a CI guard fails the build if any `node:` import reaches the bundle. On the edge, token validation and session decryption happen **in-isolate** — no round-trip to a central database.

---

## Install

```bash
npm install @ssojet/server-js
```

---

## Usage

The engine returns plain data — your adapter decides how to read/write cookies and issue redirects.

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

**Start a login** → redirect the user, set a short-lived transaction cookie:

```ts
const { authorizationUrl, transactionCookie } = await client.startLogin({ returnTo: '/dashboard' })
```

**Handle the callback** → verify everything, get a session:

```ts
const { session, sessionCookie, returnTo } = await client.handleCallback({ code, state, transactionCookie })
// Throws CallbackError / TokenError on forged state, bad token, or expired transaction.
```

**Read a session · refresh access tokens · log out:**

```ts
const session = await client.readSession(sessionCookie)            // throws SessionError if invalid/foreign-tenant
const { accessToken, session: fresh, changed } = await client.getAccessToken(session)   // auto-refreshes
const { redirectTo, idpLogoutSupported } = await client.logout({ returnTo: '/', idToken: session.idToken })
```

Need to chunk large sessions across cookies? `chunkValue`, `joinChunks`, and `MAX_COOKIE_BYTES` are exported too.

---

## Design guarantees

- **Edge-pure.** No `node:` imports, no `Buffer`, no `process`. Web Crypto only — enforced by CI.
- **No ambient config.** Every value is passed in; the engine never reads an environment. That's the adapter's job (the only layer that knows Workers vs. Node).
- **Secure by construction.** PKCE S256 · `state`/`nonce` validation · RS256 JWKS verification (issuer/audience/expiry/nonce) · single-flight token refresh · AES-256-GCM session sealing with key rotation · same-origin `returnTo` confinement.

All errors extend `SSOJetError` with a stable `.code`: `ConfigError`, `DiscoveryError`, `TokenError`, `SessionError`, `CallbackError`.

---

## Learn more

- 📚 **[SSOJet Documentation](https://ssojet.com/docs)**
- 🎯 **[`@ssojet/hono`](https://www.npmjs.com/package/@ssojet/hono)** — the five-line Hono adapter built on this engine
- 🌐 **[ssojet.com](https://ssojet.com)** — enterprise SSO & user management

---

## License

MIT © [SSOJet](https://ssojet.com)
