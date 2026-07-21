import { base64url } from 'jose'

/**
 * Cryptographically random, URL-safe string.
 * 32 bytes of entropy encodes to 43 base64url characters.
 */
export function randomString(byteLength = 32): string {
  return base64url.encode(crypto.getRandomValues(new Uint8Array(byteLength)))
}

/** SHA-256 of the input, base64url-encoded. Used for the PKCE S256 challenge. */
export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(input))
  return base64url.encode(new Uint8Array(digest))
}

/**
 * Derive a 32-byte AES-256-GCM key from a passphrase of any length.
 * SHA-256 is sufficient here: the input is a high-entropy server-side secret,
 * not a user password, so a slow KDF would add cost without adding security.
 */
export async function deriveKey(secret: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret))
  return new Uint8Array(digest)
}
