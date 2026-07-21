import { describe, it, expect } from 'vitest'
import { randomString, sha256Base64Url, deriveKey } from '../src/crypto.js'

describe('crypto primitives', () => {
  it('generates URL-safe random strings with no padding', () => {
    const s = randomString()
    expect(s).toMatch(/^[A-Za-z0-9_-]+$/)
    expect(s.length).toBe(43)
  })

  it('does not repeat', () => {
    const set = new Set(Array.from({ length: 200 }, () => randomString()))
    expect(set.size).toBe(200)
  })

  it('produces a stable, URL-safe S256 digest', async () => {
    // RFC 7636 Appendix B reference vector.
    const challenge = await sha256Base64Url('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk')
    expect(challenge).toBe('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')
  })

  it('derives exactly 32 bytes deterministically', async () => {
    const a = await deriveKey('a-secret-that-is-at-least-32-chars!!')
    const b = await deriveKey('a-secret-that-is-at-least-32-chars!!')
    expect(a.byteLength).toBe(32)
    expect([...a]).toEqual([...b])
  })

  it('derives different keys from different secrets', async () => {
    const a = await deriveKey('a-secret-that-is-at-least-32-chars!!')
    const b = await deriveKey('b-secret-that-is-at-least-32-chars!!')
    expect([...a]).not.toEqual([...b])
  })
})
