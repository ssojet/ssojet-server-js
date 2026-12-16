import { createRemoteJWKSet, jwtVerify } from 'jose'
import { TokenError } from './errors.js'
import type { UserClaims } from './session.js'

export interface VerifyOptions {
  jwksUri: string
  issuer: string
  audience: string
  clockToleranceSec: number
  /** When supplied, the token's nonce claim must match exactly. */
  nonce?: string
  /**
   * Minimum gap between JWKS re-fetches, in milliseconds. Defaults to 30s.
   *
   * Do NOT lower this in production. On encountering an unknown `kid`, jose
   * re-fetches the JWKS only once this cooldown has elapsed; without it, an
   * attacker could send tokens bearing random `kid` values and force unbounded
   * outbound requests to the IdP — a denial-of-service amplifier. Tests that
   * exercise key rotation set it to 0 deliberately.
   */
  jwksCooldownMs?: number
}

const DEFAULT_JWKS_COOLDOWN_MS = 30_000

/**
 * Per-isolate JWKS cache. jose re-fetches on an unknown `kid`, but only outside
 * the cooldown window — verified against jose 6.2.3, where an immediate rotation
 * inside the window throws ERR_JWKS_NO_MATCHING_KEY rather than re-fetching.
 * Keyed by URI *and* cooldown so differing options never share an instance.
 */
const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>()

export function clearJwksCache(): void {
  jwksCache.clear()
}

function getJwks(uri: string, cooldownMs: number) {
  const key = `${uri}|${cooldownMs}`
  let jwks = jwksCache.get(key)
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(uri), { cooldownDuration: cooldownMs })
    jwksCache.set(key, jwks)
  }
  return jwks
}

/**
 * Verifies an ID token's signature and claims. Throws TokenError on any failure.
 * A token is never trusted merely because the IdP sent it.
 */
export async function verifyIdToken(token: string, options: VerifyOptions): Promise<UserClaims> {
  let payload: Record<string, unknown>

  try {
    const result = await jwtVerify(
      token,
      getJwks(options.jwksUri, options.jwksCooldownMs ?? DEFAULT_JWKS_COOLDOWN_MS),
      {
        issuer: options.issuer,
        audience: options.audience,
        clockTolerance: options.clockToleranceSec,
        algorithms: ['RS256'],
      },
    )
    payload = result.payload as Record<string, unknown>
  } catch (cause) {
    const code = (cause as { code?: string })?.code
    if (code === 'ERR_JWT_EXPIRED') {
      throw new TokenError('The ID token has expired', { cause })
    }
    throw new TokenError('ID token verification failed', { cause })
  }

  // Checked after signature verification: never read claims from an unverified token.
  if (options.nonce !== undefined && payload.nonce !== options.nonce) {
    throw new TokenError('ID token nonce did not match the value from the login request')
  }

  if (typeof payload.sub !== 'string' || payload.sub === '') {
    throw new TokenError('ID token is missing the required "sub" claim')
  }

  // OIDC Core 3.1.3.7 requires both. jose checks their type and value only
  // when present, so a token without them would otherwise never expire.
  // Every ID token SSOJet issues carries both (core-api's JWT and MFA ID
  // token generators set them, and neither Functions nor JWT templates can
  // remove them), so this changes nothing for SSOJet-issued tokens.
  //
  // `azp` is deliberately not checked: an environment's ID-token JWT template
  // can overwrite `aud` and set `azp` (core-api does not filter reserved
  // claims there), so requiring it could reject tokens accepted today.
  if (typeof payload.exp !== 'number') {
    throw new TokenError('ID token is missing the required "exp" claim')
  }
  if (typeof payload.iat !== 'number') {
    throw new TokenError('ID token is missing the required "iat" claim')
  }

  return payload as UserClaims
}
