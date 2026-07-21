import { describe, it, expect } from 'vitest'
import * as api from '../src/index.js'

describe('public API', () => {
  it('exports the client and error types', () => {
    expect(typeof api.SSOJetClient).toBe('function')
    expect(typeof api.SSOJetError).toBe('function')
    expect(typeof api.ConfigError).toBe('function')
    expect(typeof api.CallbackError).toBe('function')
    expect(typeof api.TokenError).toBe('function')
    expect(typeof api.SessionError).toBe('function')
    expect(typeof api.DiscoveryError).toBe('function')
  })

  it('exports cookie helpers the adapter needs', () => {
    expect(typeof api.chunkValue).toBe('function')
    expect(typeof api.joinChunks).toBe('function')
    expect(api.MAX_COOKIE_BYTES).toBe(3800)
  })

  it('exports cache-clearing hooks for tests', () => {
    expect(typeof api.clearDiscoveryCache).toBe('function')
    expect(typeof api.clearJwksCache).toBe('function')
  })

  it('does not leak internal helpers', () => {
    expect('exchangeCode' in api).toBe(false)
    expect('refreshTokens' in api).toBe(false)
    // sealSession/unsealSession stay internal: the tenant-issuer check lives
    // only in SSOJetClient.readSession(), and raw access would bypass it.
    expect('sealSession' in api).toBe(false)
    expect('unsealSession' in api).toBe(false)
  })
})
