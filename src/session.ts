import { EncryptJWT, jwtDecrypt } from 'jose'
import { deriveKey } from './crypto.js'
import { SessionError } from './errors.js'

/** Claims lifted from the verified ID token. */
export interface UserClaims {
  sub: string
  [claim: string]: unknown
}

export interface SessionData {
  user: UserClaims
  accessToken: string
  refreshToken?: string
  idToken: string
  /** Access token expiry, epoch seconds. */
  expiresAt: number
}

/**
 * Browsers cap a single cookie at roughly 4096 bytes including name and
 * attributes. 3800 leaves comfortable headroom for those.
 */
export const MAX_COOKIE_BYTES = 3800

/** Encrypts with the FIRST secret. Rotating means prepending a new key. */
export async function sealSession(
  data: SessionData,
  secrets: string[],
  ttlSec: number,
): Promise<string> {
  const first = secrets[0]
  if (!first) throw new SessionError('No session secret configured')
  const key = await deriveKey(first)
  const nowSec = Math.floor(Date.now() / 1000)

  return new EncryptJWT({ ...data })
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + ttlSec)
    .encrypt(key)
}

/** Tries every secret in order, so old sessions survive a key rotation. */
export async function unsealSession(token: string, secrets: string[]): Promise<SessionData> {
  if (secrets.length === 0) throw new SessionError('No session secret configured')

  for (const secret of secrets) {
    try {
      const { payload } = await jwtDecrypt(token, await deriveKey(secret), {
        keyManagementAlgorithms: ['dir'],
        contentEncryptionAlgorithms: ['A256GCM'],
      })
      const { iat: _iat, exp: _exp, ...rest } = payload as Record<string, unknown>
      return rest as unknown as SessionData
    } catch {
      // Wrong key, tampered payload, or expired — try the next secret.
    }
  }
  throw new SessionError(
    'Session could not be decrypted; it may be expired, tampered with, or sealed under a retired key',
  )
}

/**
 * Splits an oversized cookie value into browser-safe pieces.
 * Counts UTF-16 code units (String.length), not bytes — fine here because the
 * only inputs are ASCII/base64url-encoded JWE strings, never arbitrary text.
 */
export function chunkValue(value: string, max = MAX_COOKIE_BYTES): string[] {
  if (value.length <= max) return [value]
  const chunks: string[] = []
  for (let i = 0; i < value.length; i += max) chunks.push(value.slice(i, i + max))
  return chunks
}

/** Inverse of chunkValue. Caller must supply chunks in order. */
export function joinChunks(chunks: string[]): string {
  return chunks.join('')
}
