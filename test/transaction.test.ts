import { describe, expect, it } from 'vitest'
import { sha256Base64Url } from '../src/crypto.js'
import { SessionError } from '../src/errors.js'
import {
  createTransaction,
  sanitizeReturnTo,
  sealTransaction,
  TRANSACTION_TTL_SEC,
  unsealTransaction,
} from '../src/transaction.js'

const SECRETS = ['a-secret-that-is-at-least-32-characters!!']

describe('createTransaction', () => {
  it('generates a distinct state, nonce and verifier', async () => {
    const tx = await createTransaction('/dashboard')
    expect(tx.state).not.toBe(tx.nonce)
    expect(tx.nonce).not.toBe(tx.codeVerifier)
    expect(tx.returnTo).toBe('/dashboard')
  })

  it('derives a challenge that is the S256 hash of the verifier', async () => {
    const tx = await createTransaction('/')
    expect(tx.codeChallenge).toBe(await sha256Base64Url(tx.codeVerifier))
  })

  it('never repeats state across calls', async () => {
    const states = new Set<string>()
    for (let i = 0; i < 50; i++) states.add((await createTransaction('/')).state)
    expect(states.size).toBe(50)
  })
})

describe('transaction sealing', () => {
  it('round-trips', async () => {
    const tx = await createTransaction('/dashboard')
    const out = await unsealTransaction(await sealTransaction(tx, SECRETS), SECRETS)
    expect(out.state).toBe(tx.state)
    expect(out.codeVerifier).toBe(tx.codeVerifier)
    expect(out.returnTo).toBe('/dashboard')
  })

  it('does not leak the verifier in plaintext', async () => {
    const tx = await createTransaction('/')
    expect(await sealTransaction(tx, SECRETS)).not.toContain(tx.codeVerifier)
  })

  it('rejects a transaction sealed under a different key', async () => {
    const sealed = await sealTransaction(await createTransaction('/'), SECRETS)
    await expect(
      unsealTransaction(sealed, ['different-secret-at-least-32-chars!!!']),
    ).rejects.toThrow(SessionError)
  })

  it('uses a short TTL', () => {
    expect(TRANSACTION_TTL_SEC).toBe(600)
  })
})

describe('sanitizeReturnTo', () => {
  it.each([
    ['/', '/'],
    ['/dashboard', '/dashboard'],
    ['/a/b?x=1&y=2', '/a/b?x=1&y=2'],
    ['https://evil.com/phish', '/'],
    ['//evil.com', '/'],
    ['/\\evil.com', '/'],
    ['javascript:alert(1)', '/'],
    ['', '/'],
    ['/\tfoo', '/'],
  ])('sanitizes %j to %j', (input, expected) => {
    expect(sanitizeReturnTo(input)).toBe(expected)
  })

  it('sanitizes undefined to /', () => {
    expect(sanitizeReturnTo(undefined)).toBe('/')
  })
})
