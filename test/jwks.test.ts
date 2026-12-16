import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { TokenError } from '../src/errors.js'
import { clearJwksCache, verifyIdToken } from '../src/jwks.js'
import { createMockOidc, MOCK_CLIENT_ID, MOCK_ISSUER, type MockOidc } from './fixtures/mock-oidc.js'

let mock: MockOidc
let restore: () => void
const jwksUri = `${MOCK_ISSUER}.well-known/jwks.json`

const opts = {
  jwksUri,
  issuer: MOCK_ISSUER,
  audience: MOCK_CLIENT_ID,
  clockToleranceSec: 60,
}

beforeEach(async () => {
  clearJwksCache()
  mock = await createMockOidc()
  restore = mock.install()
})
afterEach(() => restore())

describe('verifyIdToken', () => {
  it('accepts a valid token and returns its claims', async () => {
    const claims = await verifyIdToken(await mock.issueIdToken(), { ...opts, nonce: 'test-nonce' })
    expect(claims.sub).toBe('user-1')
    expect(claims.email).toBe('user@example.com')
  })

  it('rejects a token from the wrong issuer', async () => {
    const token = await mock.issueIdToken({ iss: 'https://evil.example.com/' })
    await expect(verifyIdToken(token, opts)).rejects.toThrow(TokenError)
  })

  it('rejects a token minted for another audience', async () => {
    const token = await mock.issueIdToken({ aud: 'some-other-client' })
    await expect(verifyIdToken(token, opts)).rejects.toThrow(TokenError)
  })

  it('rejects an expired token', async () => {
    const token = await mock.issueIdToken({ exp: Math.floor(Date.now() / 1000) - 3600 })
    await expect(verifyIdToken(token, opts)).rejects.toThrow(/expired/i)
  })

  it('rejects a tampered signature', async () => {
    const token = await mock.issueIdToken()
    const [h, p] = token.split('.')
    await expect(verifyIdToken(`${h}.${p}.forged`, opts)).rejects.toThrow(TokenError)
  })

  it('rejects a nonce mismatch', async () => {
    const token = await mock.issueIdToken({ nonce: 'attacker-nonce' })
    await expect(verifyIdToken(token, { ...opts, nonce: 'test-nonce' })).rejects.toThrow(/nonce/i)
  })

  it('rejects a token with no nonce when one is expected', async () => {
    const token = await mock.issueIdToken({ nonce: undefined })
    await expect(verifyIdToken(token, { ...opts, nonce: 'test-nonce' })).rejects.toThrow(/nonce/i)
  })

  it('rejects a token without exp', async () => {
    const token = await mock.issueIdToken({ exp: undefined })
    await expect(verifyIdToken(token, opts)).rejects.toThrow(/missing the required "exp"/)
  })

  it('rejects a token without iat', async () => {
    const token = await mock.issueIdToken({ iat: undefined })
    await expect(verifyIdToken(token, opts)).rejects.toThrow(/missing the required "iat"/)
  })

  it('accepts an ID token shaped like the ones SSOJet issues', async () => {
    // core-api jwtat GenerateIdToken: aud is a one-element array, nbf and
    // iat are now, exp is now + the environment's expiry; no azp.
    const now = Math.floor(Date.now() / 1000)
    const token = await mock.issueIdToken({
      aud: [MOCK_CLIENT_ID],
      nbf: now,
      scope: 'openid profile email',
      tenants: [{ id: 't1', name: 'acme', roles: [], status: 'active' }],
      tenant_id: 't1',
    })
    const claims = await verifyIdToken(token, { ...opts, nonce: 'test-nonce' })
    expect(claims.sub).toBe('user-1')
    expect(claims.aud).toEqual([MOCK_CLIENT_ID])
  })

  it('accepts an MFA ID token shaped like core-api issues (jti, nbf, no azp)', async () => {
    const now = Math.floor(Date.now() / 1000)
    const token = await mock.issueIdToken({ aud: [MOCK_CLIENT_ID], nbf: now, jti: 'abc' })
    await expect(verifyIdToken(token, opts)).resolves.toMatchObject({ sub: 'user-1' })
  })

  it('does not check azp, as before (a JWT template may set aud and azp)', async () => {
    const token = await mock.issueIdToken({
      aud: [MOCK_CLIENT_ID, 'another-audience'],
      azp: 'another-audience',
    })
    await expect(verifyIdToken(token, opts)).resolves.toMatchObject({ sub: 'user-1' })
  })

  it('caches the JWKS across verifications', async () => {
    await verifyIdToken(await mock.issueIdToken(), opts)
    await verifyIdToken(await mock.issueIdToken(), opts)
    expect(mock.calls.filter((c) => c.url.includes('jwks.json')).length).toBe(1)
  })

  it('re-fetches the JWKS when the IdP rotates signing keys', async () => {
    // cooldownDuration must be 0 here. jose refuses to re-fetch inside the
    // cooldown window, so with the 30s production default this rotation would
    // throw ERR_JWKS_NO_MATCHING_KEY. Verified against jose 6.2.3.
    const rotatable = { ...opts, jwksCooldownMs: 0 }

    // A token signed by the original key verifies and warms the cache.
    await verifyIdToken(await mock.issueIdToken(), rotatable)
    expect(mock.calls.filter((c) => c.url.includes('jwks.json')).length).toBe(1)

    // The IdP rotates: a new keypair under a NEW kid. The distinct kid is what
    // signals jose that its cached set is stale.
    const rotated = await createMockOidc('mock-key-2')
    restore()
    restore = rotated.install()

    const claims = await verifyIdToken(await rotated.issueIdToken(), rotatable)
    expect(claims.sub).toBe('user-1')
    expect(rotated.calls.filter((c) => c.url.includes('jwks.json')).length).toBeGreaterThan(0)
  })

  it('does not re-fetch inside the cooldown window', async () => {
    // The security property: an unknown kid must NOT be able to trigger an
    // unbounded number of outbound JWKS requests against the IdP.
    await verifyIdToken(await mock.issueIdToken(), opts) // default 30s cooldown
    const afterWarm = mock.calls.filter((c) => c.url.includes('jwks.json')).length

    const rotated = await createMockOidc('mock-key-3')
    restore()
    restore = rotated.install()

    await expect(verifyIdToken(await rotated.issueIdToken(), opts)).rejects.toThrow(TokenError)
    expect(rotated.calls.filter((c) => c.url.includes('jwks.json')).length).toBe(0)
    expect(afterWarm).toBe(1)
  })
})
