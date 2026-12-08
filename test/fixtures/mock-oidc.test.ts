import { createLocalJWKSet, jwtVerify } from 'jose'
import { afterEach, describe, expect, it } from 'vitest'
import { createMockOidc, MOCK_CLIENT_ID, MOCK_CLIENT_SECRET, MOCK_ISSUER } from './mock-oidc.js'

let restore: (() => void) | undefined
afterEach(() => {
  restore?.()
  restore = undefined
})

describe('mock oidc fixture', () => {
  it('serves discovery without end_session by default', async () => {
    const mock = await createMockOidc()
    restore = mock.install()
    const doc = await (await fetch(`${MOCK_ISSUER}.well-known/openid-configuration`)).json()
    expect(doc.issuer).toBe(MOCK_ISSUER)
    expect(doc.end_session_endpoint).toBeUndefined()
  })

  it('advertises end_session when enabled', async () => {
    const mock = await createMockOidc()
    mock.supportsEndSession = true
    restore = mock.install()
    const doc = await (await fetch(`${MOCK_ISSUER}.well-known/openid-configuration`)).json()
    expect(doc.end_session_endpoint).toBe(`${MOCK_ISSUER}oidc/logout`)
  })

  it('issues ID tokens verifiable against its own JWKS', async () => {
    const mock = await createMockOidc()
    restore = mock.install()
    const token = await mock.issueIdToken()
    const jwks = await (await fetch(`${MOCK_ISSUER}.well-known/jwks.json`)).json()
    const { payload } = await jwtVerify(token, createLocalJWKSet(jwks), {
      issuer: MOCK_ISSUER,
      audience: 'client-abc',
    })
    expect(payload.sub).toBe('user-1')
  })

  it('restores the original fetch', async () => {
    const mock = await createMockOidc()
    const before = globalThis.fetch
    const undo = mock.install()
    expect(globalThis.fetch).not.toBe(before)
    undo()
    expect(globalThis.fetch).toBe(before)
  })
})

describe('mock oidc token endpoint', () => {
  it('issues tokens for a valid authorization_code request', async () => {
    const mock = await createMockOidc()
    restore = mock.install()
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: 'abc123',
      code_verifier: 'verifier-xyz',
    }).toString()
    const res = await fetch(`${MOCK_ISSUER}oauth2/token`, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        authorization: `Basic ${btoa(`${MOCK_CLIENT_ID}:${MOCK_CLIENT_SECRET}`)}`,
      },
      body,
    })
    expect(res.status).toBe(200)
    const json = await res.json()
    expect(json.access_token).toBe('mock-access-token')
    const jwks = await (await fetch(`${MOCK_ISSUER}.well-known/jwks.json`)).json()
    const { payload } = await jwtVerify(json.id_token, createLocalJWKSet(jwks), {
      issuer: MOCK_ISSUER,
      audience: MOCK_CLIENT_ID,
    })
    expect(payload.sub).toBe('user-1')
  })

  it('fails exactly once when failNextTokenRequest is queued, then recovers', async () => {
    const mock = await createMockOidc()
    restore = mock.install()
    mock.failNextTokenRequest(400, { error: 'invalid_grant' })
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: 'abc123',
      code_verifier: 'verifier-xyz',
      client_id: MOCK_CLIENT_ID,
    }).toString()

    const first = await fetch(`${MOCK_ISSUER}oauth2/token`, { method: 'POST', body })
    expect(first.status).toBe(400)
    expect(await first.json()).toEqual({ error: 'invalid_grant' })

    const second = await fetch(`${MOCK_ISSUER}oauth2/token`, { method: 'POST', body })
    expect(second.status).toBe(200)
  })

  it('delays the token response by tokenDelayMs', async () => {
    const mock = await createMockOidc()
    mock.tokenDelayMs = 50
    restore = mock.install()
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: 'abc123',
      code_verifier: 'verifier-xyz',
      client_id: MOCK_CLIENT_ID,
    }).toString()

    const start = Date.now()
    await fetch(`${MOCK_ISSUER}oauth2/token`, { method: 'POST', body })
    expect(Date.now() - start).toBeGreaterThanOrEqual(50)
  })

  it('rejects an authorization_code request missing code_verifier', async () => {
    const mock = await createMockOidc()
    restore = mock.install()
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: 'abc123',
      client_id: MOCK_CLIENT_ID,
    }).toString()

    const res = await fetch(`${MOCK_ISSUER}oauth2/token`, { method: 'POST', body })
    expect(res.status).toBe(400)
    expect((await res.json()).error).toBe('invalid_request')
  })

  it('rejects a request with no client authentication', async () => {
    const mock = await createMockOidc()
    restore = mock.install()
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: 'abc123',
      code_verifier: 'verifier-xyz',
    }).toString()

    const res = await fetch(`${MOCK_ISSUER}oauth2/token`, { method: 'POST', body })
    expect(res.status).toBe(400)
    expect((await res.json()).error).toBe('invalid_client')
  })
})
