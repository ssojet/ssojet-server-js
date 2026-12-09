import { EncryptJWT, jwtDecrypt } from 'jose'
import { deriveKey, randomString, sha256Base64Url } from './crypto.js'
import { SessionError } from './errors.js'

/** A login attempt is short-lived; 10 minutes is ample for any real login. */
export const TRANSACTION_TTL_SEC = 600

export interface TransactionData {
  /** CSRF defense: echoed by the IdP, compared on callback. */
  state: string
  /** Replay defense: embedded in the ID token, compared after verification. */
  nonce: string
  /** PKCE secret, retained locally and sent only during the code exchange. */
  codeVerifier: string
  /** Path to return the user to after login completes. */
  returnTo: string
}

export interface Transaction extends TransactionData {
  /** S256 hash of codeVerifier. Sent on the authorization request. */
  codeChallenge: string
}

/**
 * Confines a post-login/logout redirect target to a same-origin absolute PATH.
 * Anything that could escape the app origin — absolute URLs, protocol-relative
 * '//host', backslash tricks '/\\host', or control characters — collapses to '/'.
 */
export function sanitizeReturnTo(returnTo: string | undefined): string {
  if (typeof returnTo !== 'string') return '/'
  if (returnTo === '/') return '/'
  // Must start with a single '/' followed by a non-slash, non-backslash char.
  if (!/^\/[^/\\]/.test(returnTo)) return '/'
  // Reject any control characters (tab/newline/etc. that URL parsing would strip).
  // biome-ignore lint/suspicious/noControlCharactersInRegex: matching control characters is the point
  if (/[\x00-\x1f\x7f]/.test(returnTo)) return '/'
  return returnTo
}

export async function createTransaction(returnTo: string): Promise<Transaction> {
  const codeVerifier = randomString()
  return {
    state: randomString(),
    nonce: randomString(),
    codeVerifier,
    codeChallenge: await sha256Base64Url(codeVerifier),
    returnTo: sanitizeReturnTo(returnTo),
  }
}

/** The challenge is recomputed on callback, so it is not persisted. */
export async function sealTransaction(tx: TransactionData, secrets: string[]): Promise<string> {
  const first = secrets[0]
  if (!first) throw new SessionError('No session secret configured')
  const nowSec = Math.floor(Date.now() / 1000)

  return new EncryptJWT({
    state: tx.state,
    nonce: tx.nonce,
    codeVerifier: tx.codeVerifier,
    returnTo: tx.returnTo,
  })
    .setProtectedHeader({ alg: 'dir', enc: 'A256GCM' })
    .setIssuedAt(nowSec)
    .setExpirationTime(nowSec + TRANSACTION_TTL_SEC)
    .encrypt(await deriveKey(first))
}

export async function unsealTransaction(
  token: string,
  secrets: string[],
): Promise<TransactionData> {
  for (const secret of secrets) {
    try {
      const { payload } = await jwtDecrypt(token, await deriveKey(secret), {
        keyManagementAlgorithms: ['dir'],
        contentEncryptionAlgorithms: ['A256GCM'],
      })
      return {
        state: payload.state as string,
        nonce: payload.nonce as string,
        codeVerifier: payload.codeVerifier as string,
        returnTo: payload.returnTo as string,
      }
    } catch {
      // Try the next key.
    }
  }
  throw new SessionError('Login transaction could not be decrypted; it may have expired')
}
