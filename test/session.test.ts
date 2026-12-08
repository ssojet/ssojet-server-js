import { describe, expect, it } from 'vitest'
import { SessionError } from '../src/errors.js'
import type { SessionData } from '../src/session.js'
import {
  chunkValue,
  joinChunks,
  MAX_COOKIE_BYTES,
  sealSession,
  unsealSession,
} from '../src/session.js'

const K1 = ['key-one-that-is-at-least-32-characters!!']
const K2 = ['key-two-that-is-at-least-32-characters!!']
const ROTATED = [K2[0]!, K1[0]!] // new key first, old key still accepted

const session: SessionData = {
  user: { sub: 'user-1', email: 'a@b.com' },
  accessToken: 'at-123',
  refreshToken: 'rt-456',
  idToken: 'id-789',
  expiresAt: 1_800_000_000,
}

describe('session sealing', () => {
  it('round-trips a session', async () => {
    const sealed = await sealSession(session, K1, 3600)
    const out = await unsealSession(sealed, K1)
    expect(out.user.sub).toBe('user-1')
    expect(out.accessToken).toBe('at-123')
    expect(out.refreshToken).toBe('rt-456')
    expect(out.expiresAt).toBe(1_800_000_000)
  })

  it('produces opaque ciphertext', async () => {
    const sealed = await sealSession(session, K1, 3600)
    expect(sealed).not.toContain('at-123')
    expect(sealed).not.toContain('user-1')
  })

  it('rejects a session sealed with an unrelated key', async () => {
    const sealed = await sealSession(session, K1, 3600)
    await expect(unsealSession(sealed, K2)).rejects.toThrow(SessionError)
  })

  it('decrypts with any configured key but encrypts with the first', async () => {
    const oldSealed = await sealSession(session, K1, 3600)
    // A session issued under the old key still opens after rotation.
    expect((await unsealSession(oldSealed, ROTATED)).user.sub).toBe('user-1')
    // Newly issued sessions no longer open under the old key alone.
    const newSealed = await sealSession(session, ROTATED, 3600)
    await expect(unsealSession(newSealed, K1)).rejects.toThrow(SessionError)
  })

  it('rejects a malformed token', async () => {
    await expect(unsealSession('not-a-jwe', K1)).rejects.toThrow(SessionError)
  })

  it('rejects an expired session', async () => {
    const sealed = await sealSession(session, K1, -10) // already expired
    await expect(unsealSession(sealed, K1)).rejects.toThrow(SessionError)
  })

  it('throws when sealing with no secret', async () => {
    await expect(sealSession(session, [], 3600)).rejects.toThrow(SessionError)
  })

  it('throws when unsealing with no secret', async () => {
    await expect(unsealSession('anything', [])).rejects.toThrow(SessionError)
  })
})

describe('cookie chunking', () => {
  it('leaves a small value in one chunk', () => {
    expect(chunkValue('short')).toEqual(['short'])
  })

  it('splits an oversized value and rejoins it exactly', () => {
    const big = 'x'.repeat(MAX_COOKIE_BYTES * 2 + 25)
    const chunks = chunkValue(big)
    expect(chunks.length).toBe(3)
    expect(chunks.every((c) => c.length <= MAX_COOKIE_BYTES)).toBe(true)
    expect(joinChunks(chunks)).toBe(big)
  })

  it('round-trips a real oversized session', async () => {
    const fat: SessionData = { ...session, accessToken: 'a'.repeat(6000) }
    const chunks = chunkValue(await sealSession(fat, K1, 3600))
    expect(chunks.length).toBeGreaterThan(1)
    expect((await unsealSession(joinChunks(chunks), K1)).accessToken).toBe('a'.repeat(6000))
  })

  it('splits exactly at the boundary', () => {
    expect(chunkValue('x'.repeat(MAX_COOKIE_BYTES)).length).toBe(1)
    expect(chunkValue('x'.repeat(MAX_COOKIE_BYTES + 1)).length).toBe(2)
  })
})
