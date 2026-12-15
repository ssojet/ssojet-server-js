import { exportJWK, generateKeyPair, SignJWT } from 'jose'
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { SSOJetClient } from '../src/client.js'
import { validateConfig } from '../src/config.js'
import { clearDiscoveryCache } from '../src/discovery.js'
import { ConfigError, DiscoveryError, TokenError } from '../src/errors.js'
import { clearJwksCache } from '../src/jwks.js'

const DOMAIN = 'acme.auth.ssojet.com'
const ROOT = `https://${DOMAIN}/`
const CLIENT_ID = 'client-abc'
const BASE = {
  domain: DOMAIN,
  clientId: CLIENT_ID,
  clientSecret: 'secret-xyz',
  appBaseUrl: 'https://myapp.com',
  sessionSecrets: ['a-secret-that-is-at-least-32-characters!!'],
}

/**
 * A provider that serves discovery at `discoveryBase` declaring
 * `declaredIssuer`, and signs ID tokens with `tokenIss`, the three things
 * that differ between SSOJet project types.
 */
async function installProvider(opts: {
  discoveryBase: string
  declaredIssuer: string
  tokenIss: string
}) {
  const { publicKey, privateKey } = await generateKeyPair('RS256')
  const jwk = { ...(await exportJWK(publicKey)), kid: 'k', alg: 'RS256', use: 'sig' }
  const requested: string[] = []
  let nonce = ''
  const original = globalThis.fetch
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
    requested.push(url)
    const json = (b: unknown, status = 200) =>
      new Response(JSON.stringify(b), { status, headers: { 'content-type': 'application/json' } })
    if (url === `${opts.discoveryBase}.well-known/openid-configuration`) {
      return json({
        issuer: opts.declaredIssuer,
        authorization_endpoint: `${opts.discoveryBase}authorize`,
        token_endpoint: `${opts.discoveryBase}oauth2/token`,
        jwks_uri: `${opts.discoveryBase}.well-known/jwks.json`,
      })
    }
    if (url === `${opts.discoveryBase}.well-known/jwks.json`) return json({ keys: [jwk] })
    if (url === `${opts.discoveryBase}oauth2/token`) {
      const now = Math.floor(Date.now() / 1000)
      const idToken = await new SignJWT({ nonce, email: 'a@acme.com' })
        .setProtectedHeader({ alg: 'RS256', kid: 'k' })
        .setIssuer(opts.tokenIss)
        .setAudience(CLIENT_ID)
        .setSubject('user-1')
        .setIssuedAt(now)
        .setExpirationTime(now + 3600)
        .sign(privateKey)
      return json({ access_token: 'at', id_token: idToken, token_type: 'Bearer', expires_in: 3600 })
    }
    return json({ error: 'not_found' }, 404)
  }) as typeof fetch
  return {
    requested,
    setNonce: (n: string) => {
      nonce = n
    },
    restore: () => {
      globalThis.fetch = original
    },
  }
}

async function login(client: SSOJetClient, provider: { setNonce: (n: string) => void }) {
  const { authorizationUrl, transactionCookie } = await client.startLogin()
  const q = new URL(authorizationUrl).searchParams
  provider.setNonce(q.get('nonce')!)
  return client.handleCallback({ code: 'c', state: q.get('state')!, transactionCookie })
}

let restore = () => {}
beforeEach(() => {
  clearDiscoveryCache()
  clearJwksCache()
})
afterEach(() => restore())

describe('issuer option: config', () => {
  it('defaults to the domain root for issuer and discovery', () => {
    const c = validateConfig(BASE)
    expect(c.issuer).toBe(ROOT)
    expect(c.discoveryIssuer).toBe(ROOT)
    expect(c.discoveryUrl).toBe(`${ROOT}.well-known/openid-configuration`)
  })

  it.each([`${ROOT}v1/`, `${ROOT}v1`, `https://${DOMAIN}/v1//`])(
    'an issuer with a path on the domain (%s) moves discovery under it',
    (issuer) => {
      const c = validateConfig({ ...BASE, issuer })
      expect(c.issuer).toBe(`${ROOT}v1/`)
      expect(c.discoveryIssuer).toBe(`${ROOT}v1/`)
      expect(c.discoveryUrl).toBe(`${ROOT}v1/.well-known/openid-configuration`)
    },
  )

  it('a custom issuer is kept exactly; discovery stays on the domain', () => {
    const c = validateConfig({ ...BASE, issuer: 'https://login.acme.com' })
    expect(c.issuer).toBe('https://login.acme.com')
    expect(c.discoveryIssuer).toBe(ROOT)
  })

  it.each([
    ['empty', '  '],
    ['http on the SSOJet domain', `http://${DOMAIN}/v1/`],
    ['a query', `${ROOT}v1/?x=1`],
    ['a fragment', `${ROOT}v1/#x`],
  ])('refuses %s', (_l, issuer) => {
    expect(() => validateConfig({ ...BASE, issuer })).toThrow(ConfigError)
  })
})

describe('issuer option: login against each project type', () => {
  it('default project: unchanged behaviour', async () => {
    const p = await installProvider({ discoveryBase: ROOT, declaredIssuer: ROOT, tokenIss: ROOT })
    restore = p.restore
    const { session } = await login(new SSOJetClient(BASE), p)
    expect(session.user.iss).toBe(ROOT)
  })

  it('/v1/ project without the option fails, as before (documents the bug)', async () => {
    const v1 = `${ROOT}v1/`
    const p = await installProvider({ discoveryBase: v1, declaredIssuer: v1, tokenIss: v1 })
    restore = p.restore
    await expect(new SSOJetClient(BASE).startLogin()).rejects.toThrow(DiscoveryError)
  })

  it('/v1/ project with issuer set: discovery, login and session all work', async () => {
    const v1 = `${ROOT}v1/`
    const p = await installProvider({ discoveryBase: v1, declaredIssuer: v1, tokenIss: v1 })
    restore = p.restore
    const client = new SSOJetClient({ ...BASE, issuer: v1 })
    const { session, sessionCookie } = await login(client, p)
    expect(session.user.iss).toBe(v1)
    expect(p.requested[0]).toBe(`${v1}.well-known/openid-configuration`)
    expect((await client.readSession(sessionCookie)).user.sub).toBe('user-1')
  })

  it('custom-issuer project with issuer set: login and session work', async () => {
    const custom = 'https://login.acme.com'
    const p = await installProvider({ discoveryBase: ROOT, declaredIssuer: ROOT, tokenIss: custom })
    restore = p.restore
    const client = new SSOJetClient({ ...BASE, issuer: custom })
    const { session, sessionCookie } = await login(client, p)
    expect(session.user.iss).toBe(custom)
    expect((await client.readSession(sessionCookie)).user.iss).toBe(custom)
  })

  it('custom-issuer project without the option is still refused', async () => {
    const p = await installProvider({
      discoveryBase: ROOT,
      declaredIssuer: ROOT,
      tokenIss: 'https://login.acme.com',
    })
    restore = p.restore
    await expect(login(new SSOJetClient(BASE), p)).rejects.toThrow(TokenError)
  })

  it('a token from any other issuer is refused even with the option set', async () => {
    const p = await installProvider({
      discoveryBase: ROOT,
      declaredIssuer: ROOT,
      tokenIss: 'https://attacker.example',
    })
    restore = p.restore
    const client = new SSOJetClient({ ...BASE, issuer: 'https://login.acme.com' })
    await expect(login(client, p)).rejects.toThrow(TokenError)
  })

  it('discovery declaring the wrong issuer is refused (Discovery 4.3)', async () => {
    const v1 = `${ROOT}v1/`
    const p = await installProvider({ discoveryBase: v1, declaredIssuer: ROOT, tokenIss: v1 })
    restore = p.restore
    await expect(new SSOJetClient({ ...BASE, issuer: v1 }).startLogin()).rejects.toThrow(
      DiscoveryError,
    )
  })

  it('a session sealed for one issuer is refused by a client for another', async () => {
    const p = await installProvider({ discoveryBase: ROOT, declaredIssuer: ROOT, tokenIss: ROOT })
    restore = p.restore
    const { sessionCookie } = await login(new SSOJetClient(BASE), p)
    const other = new SSOJetClient({ ...BASE, issuer: 'https://login.acme.com' })
    await expect(other.readSession(sessionCookie)).rejects.toThrow(/different tenant/)
  })
})
