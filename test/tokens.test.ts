import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { TokenError } from '../src/errors.js'
import { clearInflightRefreshes, exchangeCode, refreshTokens } from '../src/tokens.js'
import {
  createMockOidc,
  MOCK_CLIENT_ID,
  MOCK_CLIENT_SECRET,
  MOCK_ISSUER,
  type MockOidc,
} from './fixtures/mock-oidc.js'

let mock: MockOidc
let restore: () => void
const tokenEndpoint = `${MOCK_ISSUER}oauth2/token`
const creds = { clientId: MOCK_CLIENT_ID, clientSecret: MOCK_CLIENT_SECRET }

beforeEach(async () => {
  clearInflightRefreshes()
  mock = await createMockOidc()
  restore = mock.install()
})
afterEach(() => restore())

describe('exchangeCode', () => {
  it('returns tokens with an absolute expiry', async () => {
    const before = Math.floor(Date.now() / 1000)
    const r = await exchangeCode({
      tokenEndpoint,
      ...creds,
      code: 'auth-code',
      codeVerifier: 'verifier',
      redirectUri: 'https://myapp.com/auth/callback',
    })
    expect(r.accessToken).toBe('mock-access-token')
    expect(r.refreshToken).toBe('mock-refresh-token')
    expect(r.expiresAt).toBeGreaterThanOrEqual(before + 3600)
  })

  it('authenticates with HTTP Basic', async () => {
    await exchangeCode({
      tokenEndpoint,
      ...creds,
      code: 'auth-code',
      codeVerifier: 'verifier',
      redirectUri: 'https://myapp.com/auth/callback',
    })
    const call = mock.calls.find((c) => c.url === tokenEndpoint)!
    const expected = `Basic ${btoa(`${MOCK_CLIENT_ID}:${MOCK_CLIENT_SECRET}`)}`
    expect(call.headers['authorization']).toBe(expected)
  })

  it('sends the PKCE verifier and never the secret in the body', async () => {
    await exchangeCode({
      tokenEndpoint,
      ...creds,
      code: 'auth-code',
      codeVerifier: 'my-verifier',
      redirectUri: 'https://myapp.com/auth/callback',
    })
    const body = mock.calls.find((c) => c.url === tokenEndpoint)!.body!
    const params = new URLSearchParams(body)
    expect(params.get('grant_type')).toBe('authorization_code')
    expect(params.get('code_verifier')).toBe('my-verifier')
    expect(params.get('code')).toBe('auth-code')
    expect(body).not.toContain(MOCK_CLIENT_SECRET)
  })

  it('surfaces an IdP error as TokenError', async () => {
    mock.failNextTokenRequest(400, { error: 'invalid_grant', error_description: 'code expired' })
    await expect(
      exchangeCode({
        tokenEndpoint,
        ...creds,
        code: 'bad',
        codeVerifier: 'v',
        redirectUri: 'https://myapp.com/auth/callback',
      }),
    ).rejects.toThrow(/invalid_grant/)
  })
})

describe('refreshTokens', () => {
  it('exchanges a refresh token', async () => {
    const r = await refreshTokens({ tokenEndpoint, ...creds, refreshToken: 'rt' })
    expect(r.accessToken).toBe('mock-access-token')
    const params = new URLSearchParams(mock.calls.find((c) => c.url === tokenEndpoint)!.body!)
    expect(params.get('grant_type')).toBe('refresh_token')
    expect(params.get('refresh_token')).toBe('rt')
  })

  it('reuses the prior refresh token when the IdP omits a new one', async () => {
    mock.tokenResponse = { access_token: 'at2', token_type: 'Bearer', expires_in: 3600 }
    const r = await refreshTokens({ tokenEndpoint, ...creds, refreshToken: 'original-rt' })
    expect(r.refreshToken).toBe('original-rt')
  })

  it('collapses concurrent refreshes for one session into a single request', async () => {
    mock.tokenDelayMs = 50
    const results = await Promise.all(
      Array.from({ length: 5 }, () =>
        refreshTokens({ tokenEndpoint, ...creds, refreshToken: 'rt' }),
      ),
    )
    expect(mock.calls.filter((c) => c.url === tokenEndpoint).length).toBe(1)
    expect(new Set(results.map((r) => r.accessToken)).size).toBe(1)
  })

  it('does not collapse refreshes belonging to different sessions', async () => {
    mock.tokenDelayMs = 50
    await Promise.all([
      refreshTokens({ tokenEndpoint, ...creds, refreshToken: 'rt-a' }),
      refreshTokens({ tokenEndpoint, ...creds, refreshToken: 'rt-b' }),
    ])
    expect(mock.calls.filter((c) => c.url === tokenEndpoint).length).toBe(2)
  })

  it('allows a retry after a failure', async () => {
    mock.failNextTokenRequest(400, { error: 'invalid_grant' })
    await expect(refreshTokens({ tokenEndpoint, ...creds, refreshToken: 'rt' })).rejects.toThrow(
      TokenError,
    )
    // The failed promise must not be left in the in-flight map.
    const r = await refreshTokens({ tokenEndpoint, ...creds, refreshToken: 'rt' })
    expect(r.accessToken).toBe('mock-access-token')
  })
})
