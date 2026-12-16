import { exportJWK, generateKeyPair, SignJWT } from 'jose'

export const MOCK_DOMAIN = 'test-tenant.auth.ssojet.com'
export const MOCK_ISSUER = `https://${MOCK_DOMAIN}/`
export const MOCK_CLIENT_ID = 'client-abc'
export const MOCK_CLIENT_SECRET = 'secret-xyz'

export interface MockOidc {
  discoveryDoc: Record<string, unknown>
  /** Install as globalThis.fetch. Returns a restore function. */
  install(): () => void
  /** Mint a signed ID token. Overrides let tests forge invalid ones. */
  issueIdToken(overrides?: Record<string, unknown>): Promise<string>
  /** Every request the fixture received, for assertions. */
  calls: Array<{ url: string; method: string; body?: string; headers: Record<string, string> }>
  /** Queue a token endpoint failure for the next call. */
  failNextTokenRequest(status: number, body: unknown): void
  /** Fixed token endpoint response. Mutate to test refresh behavior. */
  tokenResponse: Record<string, unknown>
  /** Overrides applied to the next id_token issued BY THE TOKEN ENDPOINT. Simulates the IdP correlating the /authorize nonce via the auth code. Default {} → issueIdToken's own default nonce ('test-nonce'). */
  idTokenOverrides: Record<string, unknown>
  /** Set false to simulate a tenant without RP-initiated logout (the current reality). */
  supportsEndSession: boolean
  /** Milliseconds the token endpoint stalls, for single-flight testing. */
  tokenDelayMs: number
}

/**
 * @param kid Key ID published in the JWKS and stamped on issued tokens.
 *            Pass a different value to simulate the IdP rotating signing keys.
 */
export async function createMockOidc(kid = 'mock-key-1'): Promise<MockOidc> {
  const { publicKey, privateKey } = await generateKeyPair('RS256', { extractable: true })
  const jwk = { ...(await exportJWK(publicKey)), kid, alg: 'RS256', use: 'sig' }

  const mock: MockOidc = {
    calls: [],
    supportsEndSession: false,
    tokenDelayMs: 0,
    tokenResponse: {
      access_token: 'mock-access-token',
      refresh_token: 'mock-refresh-token',
      token_type: 'Bearer',
      expires_in: 3600,
    },
    idTokenOverrides: {},
    discoveryDoc: {},
    // Replaced below; present here so the literal satisfies MockOidc under strict mode.
    failNextTokenRequest: () => {},
    install: () => () => {},
    issueIdToken: async () => '',
  }

  let pendingFailure: { status: number; body: unknown } | null = null
  mock.failNextTokenRequest = (status, body) => {
    pendingFailure = { status, body }
  }

  const buildDiscovery = () => {
    const doc: Record<string, unknown> = {
      issuer: MOCK_ISSUER,
      authorization_endpoint: `${MOCK_ISSUER}authorize`,
      token_endpoint: `${MOCK_ISSUER}oauth2/token`,
      userinfo_endpoint: `${MOCK_ISSUER}userinfo`,
      jwks_uri: `${MOCK_ISSUER}.well-known/jwks.json`,
      code_challenge_methods_supported: ['S256'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      id_token_signing_alg_values_supported: ['RS256'],
      token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post'],
      scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
    }
    // Mirrors production: absent unless explicitly enabled.
    if (mock.supportsEndSession) doc.end_session_endpoint = `${MOCK_ISSUER}oidc/logout`
    return doc
  }

  Object.defineProperty(mock, 'discoveryDoc', { get: buildDiscovery, enumerable: true })

  mock.issueIdToken = async (overrides = {}) => {
    const nowSec = Math.floor(Date.now() / 1000)
    const claims: Record<string, unknown> = {
      nonce: 'test-nonce',
      email: 'user@example.com',
      name: 'Test User',
      ...overrides,
    }
    let jwt = new SignJWT(claims)
      .setProtectedHeader({ alg: 'RS256', kid })
      .setIssuer((overrides.iss as string) ?? MOCK_ISSUER)
      .setAudience((overrides.aud as string) ?? MOCK_CLIENT_ID)
      .setSubject((overrides.sub as string) ?? 'user-1')
    // Pass `iat: undefined` or `exp: undefined` to issue a token without it.
    if (!('iat' in overrides)) jwt = jwt.setIssuedAt(nowSec)
    if (!('exp' in overrides)) jwt = jwt.setExpirationTime(nowSec + 3600)
    return jwt.sign(privateKey)
  }

  mock.install = () => {
    const original = globalThis.fetch

    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
      const method = init?.method ?? 'GET'
      const body = typeof init?.body === 'string' ? init.body : undefined
      const headers: Record<string, string> = {}
      new Headers(init?.headers).forEach((v, k) => {
        headers[k] = v
      })
      mock.calls.push({ url, method, body, headers })

      const json = (data: unknown, status = 200) =>
        new Response(JSON.stringify(data), {
          status,
          headers: { 'content-type': 'application/json' },
        })

      if (url.endsWith('/.well-known/openid-configuration')) return json(buildDiscovery())
      if (url.endsWith('/.well-known/jwks.json')) return json({ keys: [jwk] })

      if (url.endsWith('/oauth2/token')) {
        if (pendingFailure) {
          const f = pendingFailure
          pendingFailure = null
          return json(f.body, f.status)
        }
        if (mock.tokenDelayMs > 0) {
          await new Promise((r) => setTimeout(r, mock.tokenDelayMs))
        }

        const params = new URLSearchParams(body ?? '')
        const grantType = params.get('grant_type')
        const hasClientAuth =
          headers['authorization'] !== undefined || params.get('client_id') !== null
        if (!hasClientAuth) return json({ error: 'invalid_client' }, 400)
        if (
          grantType === 'authorization_code' &&
          (!params.get('code') || !params.get('code_verifier'))
        ) {
          return json({ error: 'invalid_request' }, 400)
        }
        return json({
          ...mock.tokenResponse,
          id_token: await mock.issueIdToken(mock.idTokenOverrides),
        })
      }

      return json({ error: 'not_found', url }, 404)
    }) as typeof fetch

    return () => {
      globalThis.fetch = original
    }
  }

  return mock
}
