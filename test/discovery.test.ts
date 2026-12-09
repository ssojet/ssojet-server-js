import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { clearDiscoveryCache, discover } from '../src/discovery.js'
import { DiscoveryError } from '../src/errors.js'
import { createMockOidc, MOCK_DOMAIN, MOCK_ISSUER, type MockOidc } from './fixtures/mock-oidc.js'

let mock: MockOidc
let restore: () => void

beforeEach(async () => {
  clearDiscoveryCache()
  mock = await createMockOidc()
  restore = mock.install()
})
afterEach(() => restore())

describe('discover', () => {
  it('returns the parsed metadata', async () => {
    const meta = await discover(MOCK_DOMAIN)
    expect(meta.issuer).toBe(MOCK_ISSUER)
    expect(meta.token_endpoint).toBe(`${MOCK_ISSUER}oauth2/token`)
    expect(meta.jwks_uri).toBe(`${MOCK_ISSUER}.well-known/jwks.json`)
  })

  it('reports absent optional endpoints as undefined rather than throwing', async () => {
    const meta = await discover(MOCK_DOMAIN)
    expect(meta.end_session_endpoint).toBeUndefined()
    expect(meta.revocation_endpoint).toBeUndefined()
  })

  it('caches, issuing only one network call', async () => {
    await discover(MOCK_DOMAIN)
    await discover(MOCK_DOMAIN)
    const hits = mock.calls.filter((c) => c.url.includes('openid-configuration'))
    expect(hits.length).toBe(1)
  })

  it('deduplicates concurrent cold calls', async () => {
    await Promise.all([discover(MOCK_DOMAIN), discover(MOCK_DOMAIN), discover(MOCK_DOMAIN)])
    const hits = mock.calls.filter((c) => c.url.includes('openid-configuration'))
    expect(hits.length).toBe(1)
  })

  it('throws DiscoveryError on a non-200 response', async () => {
    restore()
    globalThis.fetch = (async () => new Response('nope', { status: 500 })) as typeof fetch
    await expect(discover('broken.auth.ssojet.com')).rejects.toThrow(DiscoveryError)
  })

  it('does not cache a failure', async () => {
    const original = globalThis.fetch
    restore()
    let calls = 0
    globalThis.fetch = (async () => {
      calls++
      return new Response('nope', { status: 500 })
    }) as typeof fetch
    await expect(discover('broken.auth.ssojet.com')).rejects.toThrow(DiscoveryError)
    await expect(discover('broken.auth.ssojet.com')).rejects.toThrow(DiscoveryError)
    expect(calls).toBe(2)
    globalThis.fetch = original
  })

  it('rejects metadata missing a required endpoint', async () => {
    restore()
    globalThis.fetch = (async () =>
      new Response(JSON.stringify({ issuer: MOCK_ISSUER }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })) as typeof fetch
    await expect(discover('partial.auth.ssojet.com')).rejects.toThrow(/authorization_endpoint/)
  })

  it('rejects a discovery document whose issuer does not match the domain', async () => {
    restore()
    globalThis.fetch = (async () =>
      new Response(
        JSON.stringify({
          issuer: 'https://attacker.auth.ssojet.com/',
          authorization_endpoint: 'https://x/authorize',
          token_endpoint: 'https://x/oauth2/token',
          jwks_uri: 'https://x/.well-known/jwks.json',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )) as typeof fetch
    await expect(discover(MOCK_DOMAIN)).rejects.toThrow(/issuer/i)
  })
})
