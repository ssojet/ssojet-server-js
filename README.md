<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ssojet.com/images/logo-white.png">
    <source media="(prefers-color-scheme: light)" srcset="https://ssojet.com/images/logo-black.png">
    <img alt="SSOJet" src="https://ssojet.com/images/logo-black.png" width="220">
  </picture>
</div>

<p align="center">
  The framework-agnostic OpenID Connect engine for SSOJet.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/@ssojet/server-js"><img src="https://img.shields.io/npm/v/@ssojet/server-js.svg" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/@ssojet/server-js"><img src="https://img.shields.io/npm/dm/@ssojet/server-js.svg" alt="npm downloads"></a>
  <a href="https://opensource.org/licenses/MIT"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
</p>

<p align="center">
  📚 <a href="https://ssojet.com/docs">Documentation</a> &nbsp;·&nbsp; 💬 <a href="#feedback">Feedback</a>
</p>

---

`@ssojet/server-js` implements the OpenID Connect authorization-code flow (with PKCE), ID-token verification, encrypted sessions, and token refresh. It is built on Web Standards — `fetch`, Web Crypto, `Request`/`Response` — with `jose` as its only dependency and no `node:` imports, so it runs unmodified on Node.js, Bun, Deno, Cloudflare Workers, and Vercel Edge.

The engine has no knowledge of HTTP frameworks or cookies; it works with plain data, leaving transport concerns to the adapter. If you are building a Hono application, use [`@ssojet/hono`](https://www.npmjs.com/package/@ssojet/hono) instead — it is a thin, five-line integration built on this package.

## Installation

```bash
npm install @ssojet/server-js
```

## Getting started

```ts
import { SSOJetClient } from '@ssojet/server-js'

const client = new SSOJetClient({
  domain: 'your-tenant.auth.ssojet.com',
  clientId: process.env.SSOJET_CLIENT_ID!,
  clientSecret: process.env.SSOJET_CLIENT_SECRET!,
  appBaseUrl: 'https://your-app.com',
  sessionSecrets: [process.env.SSOJET_SESSION_ENCRYPTION_KEY!],
})
```

Start a login and redirect the user:

```ts
const { authorizationUrl, transactionCookie } = await client.startLogin({ returnTo: '/dashboard' })
// Set `transactionCookie` as a short-lived cookie, then redirect to `authorizationUrl`.
```

Complete the callback:

```ts
const { session, sessionCookie, returnTo } = await client.handleCallback({ code, state, transactionCookie })
// Set `sessionCookie`, clear the transaction cookie, and redirect to `returnTo`.
```

Read a session, refresh access tokens, and log out:

```ts
const session = await client.readSession(sessionCookie)
const { accessToken, session: refreshed, changed } = await client.getAccessToken(session)
const { redirectTo } = await client.logout({ returnTo: '/', idToken: session.idToken })
```

The client validates `state` (CSRF), `nonce` (replay), and the ID-token signature against the tenant's JWKS before any claim is trusted. All errors extend `SSOJetError` with a stable `code`. See the [documentation](https://ssojet.com/docs) for the full API.

## Feedback

### Contributing

Contributions are welcome. Please open an issue to discuss a change before submitting a pull request.

### Raising issues

If you find a bug or have a feature request, please [open an issue](https://github.com/ssojet/ssojet-server-js/issues).

## Security

If you believe you have found a security vulnerability, please do not open a public issue. Report it privately to the SSOJet team via [ssojet.com](https://ssojet.com).

## About SSOJet

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ssojet.com/images/logo-white.png">
    <source media="(prefers-color-scheme: light)" srcset="https://ssojet.com/images/logo-black.png">
    <img alt="SSOJet" src="https://ssojet.com/images/logo-black.png" width="150">
  </picture>
</div>

<p align="center">
  SSOJet helps B2B SaaS companies add enterprise single sign-on to their existing
  authentication in days, not months — without a rebuild.
  <br><br>
  Learn more at <a href="https://ssojet.com">ssojet.com</a>.
</p>

## License

MIT — see [LICENSE](./LICENSE).
