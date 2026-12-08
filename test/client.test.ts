import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { SSOJetClient } from '../src/client.js'
import { clearDiscoveryCache } from '../src/discovery.js'
import { CallbackError } from '../src/errors.js'
import { clearJwksCache } from '../src/jwks.js'
import { clearInflightRefreshes } from '../src/tokens.js'
import {
  createMockOidc,
  MOCK_CLIENT_ID,
  MOCK_CLIENT_SECRET,
  MOCK_DOMAIN,
  MOCK_ISSUER,
  type MockOidc,
} from './fixtures/mock-oidc.js'

let mock: MockOidc
let restore: () => void
let client: SSOJetClient

beforeEach(async () => {
  clearDiscoveryCache()
  clearJwksCache()
  clearInflightRefreshes()
  mock = await createMockOidc()
  restore = mock.install()
  client = new SSOJetClient({
    domain: MOCK_DOMAIN,
    clientId: MOCK_CLIENT_ID,
    clientSecret: MOCK_CLIENT_SECRET,
    appBaseUrl: 'https://myapp.com',
    sessionSecrets: ['a-secret-that-is-at-least-32-characters!!'],
  })
})
afterEach(() => restore())

describe('startLogin', () => {
  it('builds an authorization URL with PKCE', async () => {
    const { authorizationUrl } = await client.startLogin({ returnTo: '/dashboard' })
    const url = new URL(authorizationUrl)
    expect(url.origin + url.pathname).toBe(`${MOCK_ISSUER}authorize`)
    expect(url.searchParams.get('response_type')).toBe('code')
    expect(url.searchParams.get('client_id')).toBe(MOCK_CLIENT_ID)
    expect(url.searchParams.get('redirect_uri')).toBe('https://myapp.com/auth/callback')
    expect(url.searchParams.get('code_challenge_method')).toBe('S256')
    expect(url.searchParams.get('code_challenge')).toBeTruthy()
    expect(url.searchParams.get('scope')).toBe('openid profile email offline_access')
  })

  it('never puts the code_verifier in the URL', async () => {
    const { authorizationUrl, transactionCookie } = await client.startLogin({ returnTo: '/' })
    const verifier = (await client.readTransaction(transactionCookie)).codeVerifier
    expect(authorizationUrl).not.toContain(verifier)
  })

  it('merges configured authorizationParams', async () => {
    const c = new SSOJetClient({
      domain: MOCK_DOMAIN,
      clientId: MOCK_CLIENT_ID,
      clientSecret: MOCK_CLIENT_SECRET,
      appBaseUrl: 'https://myapp.com',
      sessionSecrets: ['a-secret-that-is-at-least-32-characters!!'],
      authorizationParams: { connection: 'okta-acme' },
    })
    const url = new URL((await c.startLogin({ returnTo: '/' })).authorizationUrl)
    expect(url.searchParams.get('connection')).toBe('okta-acme')
  })

  it('lets per-request params override configured ones', async () => {
    const c = new SSOJetClient({
      domain: MOCK_DOMAIN,
      clientId: MOCK_CLIENT_ID,
      clientSecret: MOCK_CLIENT_SECRET,
      appBaseUrl: 'https://myapp.com',
      sessionSecrets: ['a-secret-that-is-at-least-32-characters!!'],
      authorizationParams: { connection: 'default-conn' },
    })
    const url = new URL(
      (
        await c.startLogin({
          returnTo: '/',
          authorizationParams: { connection: 'override-conn' },
        })
      ).authorizationUrl,
    )
    expect(url.searchParams.get('connection')).toBe('override-conn')
  })

  it('rejects authorizationParams that override a reserved OIDC parameter', async () => {
    const c = new SSOJetClient({
      domain: MOCK_DOMAIN,
      clientId: MOCK_CLIENT_ID,
      clientSecret: MOCK_CLIENT_SECRET,
      appBaseUrl: 'https://myapp.com',
      sessionSecrets: ['a-secret-that-is-at-least-32-characters!!'],
    })
    await expect(
      c.startLogin({ returnTo: '/', authorizationParams: { state: 'attacker' } }),
    ).rejects.toThrow(/reserved/i)
  })
})

describe('handleCallback', () => {
  async function login(returnTo = '/dashboard') {
    const { authorizationUrl, transactionCookie } = await client.startLogin({ returnTo })
    const url = new URL(authorizationUrl)
    mock.idTokenOverrides = { nonce: url.searchParams.get('nonce')! }
    return { state: url.searchParams.get('state')!, transactionCookie }
  }

  it('completes the flow and returns a session', async () => {
    const { state, transactionCookie } = await login()
    const result = await client.handleCallback({
      code: 'auth-code',
      state,
      transactionCookie,
    })
    expect(result.session.user.sub).toBe('user-1')
    expect(result.session.accessToken).toBe('mock-access-token')
    expect(result.returnTo).toBe('/dashboard')
  })

  it('rejects a mismatched state (CSRF)', async () => {
    const { transactionCookie } = await login()
    await expect(
      client.handleCallback({
        code: 'auth-code',
        state: 'attacker-supplied-state',
        transactionCookie,
      }),
    ).rejects.toThrow(/state/i)
  })

  it('rejects a missing transaction cookie', async () => {
    await expect(
      client.handleCallback({
        code: 'auth-code',
        state: 'anything',
        transactionCookie: undefined,
      }),
    ).rejects.toThrow(CallbackError)
  })

  it('reports an expired or tampered transaction cookie as a CallbackError', async () => {
    const { authorizationUrl } = await client.startLogin({ returnTo: '/' })
    const state = new URL(authorizationUrl).searchParams.get('state')!
    await expect(
      client.handleCallback({ code: 'auth-code', state, transactionCookie: 'not-a-valid-jwe' }),
    ).rejects.toThrow(CallbackError)
  })

  it('surfaces an IdP-reported error without exchanging', async () => {
    const { transactionCookie } = await login()
    await expect(
      client.handleCallback({
        transactionCookie,
        error: 'access_denied',
        error_description: 'User declined',
      }),
    ).rejects.toThrow(/access_denied/)
  })

  it('rejects an ID token whose nonce does not match (replay defense)', async () => {
    const { state, transactionCookie } = await login()

    // Keep the SAME signing key and override only the nonce. Minting a fresh
    // mock here would change the keypair, so the token would fail on signature
    // and the test would pass without ever exercising the nonce check.
    const original = mock.issueIdToken.bind(mock)
    mock.issueIdToken = (overrides = {}) => original({ ...overrides, nonce: 'attacker-nonce' })

    await expect(
      client.handleCallback({ code: 'auth-code', state, transactionCookie }),
    ).rejects.toThrow(/nonce/i)
  })

  it('confines returnTo to a local path through the full flow', async () => {
    const { authorizationUrl, transactionCookie } = await client.startLogin({
      returnTo: 'https://evil.example.com',
    })
    const url = new URL(authorizationUrl)
    mock.idTokenOverrides = { nonce: url.searchParams.get('nonce')! }
    const state = url.searchParams.get('state')!
    const result = await client.handleCallback({ code: 'auth-code', state, transactionCookie })
    expect(result.returnTo).toBe('/')
  })

  it('rejects a session minted for a different tenant issuer', async () => {
    // Build a valid session, then tamper the issuer and re-seal with the same secrets.
    const { state, transactionCookie } = await login()
    const { session, sessionCookie } = await client.handleCallback({
      code: 'auth-code',
      state,
      transactionCookie,
    })
    // A normal session reads back fine:
    expect((await client.readSession(sessionCookie)).user.sub).toBe('user-1')
    // Forge a cross-tenant session sealed with the same secrets:
    const foreign = {
      ...session,
      user: { ...session.user, iss: 'https://other-tenant.auth.ssojet.com/' },
    }
    const foreignCookie = await client.sealSession(foreign)
    await expect(client.readSession(foreignCookie)).rejects.toThrow(/tenant/i)
  })
})

describe('getAccessToken', () => {
  it('retains a rotated id_token after a refresh', async () => {
    const { authorizationUrl, transactionCookie } = await client.startLogin({ returnTo: '/' })
    const url = new URL(authorizationUrl)
    mock.idTokenOverrides = { nonce: url.searchParams.get('nonce')! }
    const state = url.searchParams.get('state')!
    const { session } = await client.handleCallback({ code: 'auth-code', state, transactionCookie })

    // Force the session to look expired, so getAccessToken must refresh.
    const expired = { ...session, expiresAt: Math.floor(Date.now() / 1000) - 10 }

    // The IdP mints a distinguishably different id_token on the refresh call.
    mock.idTokenOverrides = { sub: 'user-1', refreshed: true }

    const result = await client.getAccessToken(expired)
    expect(result.changed).toBe(true)
    expect(result.session.idToken).not.toBe(session.idToken)
  })
})

describe('logout', () => {
  it('returns a local-only redirect when the IdP has no end_session_endpoint', async () => {
    const r = await client.logout({ returnTo: '/goodbye' })
    expect(r.idpLogoutSupported).toBe(false)
    expect(r.redirectTo).toBe('https://myapp.com/goodbye')
  })

  it('redirects to the IdP once end_session_endpoint is advertised', async () => {
    mock.supportsEndSession = true
    clearDiscoveryCache()
    const r = await client.logout({ returnTo: '/goodbye', idToken: 'id-token-value' })
    expect(r.idpLogoutSupported).toBe(true)
    const url = new URL(r.redirectTo)
    expect(url.origin + url.pathname).toBe(`${MOCK_ISSUER}oidc/logout`)
    expect(url.searchParams.get('post_logout_redirect_uri')).toBe('https://myapp.com/goodbye')
    expect(url.searchParams.get('id_token_hint')).toBe('id-token-value')
  })

  it('never redirects off-origin on logout (open-redirect defense)', async () => {
    const r = await client.logout({ returnTo: 'https://evil.example.com/phish' })
    expect(r.redirectTo).toBe('https://myapp.com/')
  })
})
