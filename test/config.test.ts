import { describe, expect, it } from 'vitest'
import { validateConfig } from '../src/config.js'
import { ConfigError } from '../src/errors.js'

const valid = {
  domain: 'dns-mo.auth.ssojet.com',
  clientId: 'client-abc',
  clientSecret: 'secret-xyz',
  appBaseUrl: 'https://myapp.com',
  sessionSecrets: ['a-secret-that-is-at-least-32-chars!!'],
}

describe('validateConfig', () => {
  it('applies documented defaults', () => {
    const c = validateConfig(valid)
    expect(c.scope).toBe('openid profile email offline_access')
    expect(c.clockToleranceSec).toBe(60)
    expect(c.issuer).toBe('https://dns-mo.auth.ssojet.com/')
  })

  it('strips a protocol accidentally included in domain', () => {
    expect(validateConfig({ ...valid, domain: 'https://dns-mo.auth.ssojet.com' }).issuer).toBe(
      'https://dns-mo.auth.ssojet.com/',
    )
  })

  it('removes a trailing slash from appBaseUrl', () => {
    expect(validateConfig({ ...valid, appBaseUrl: 'https://myapp.com/' }).appBaseUrl).toBe(
      'https://myapp.com',
    )
  })

  it.each(['domain', 'clientId', 'clientSecret', 'appBaseUrl'] as const)(
    'rejects missing %s',
    (field) => {
      const bad = { ...valid, [field]: '' }
      expect(() => validateConfig(bad)).toThrow(ConfigError)
    },
  )

  it('rejects a session secret shorter than 32 characters', () => {
    expect(() => validateConfig({ ...valid, sessionSecrets: ['too-short'] })).toThrow(
      /at least 32 characters/,
    )
  })

  it('rejects an empty session secret list', () => {
    expect(() => validateConfig({ ...valid, sessionSecrets: [] })).toThrow(ConfigError)
  })

  it.each(['https://', 'http://', '///'])(
    'rejects a domain that is empty after normalization: %s',
    (domain) => {
      expect(() => validateConfig({ ...valid, domain })).toThrow(ConfigError)
    },
  )

  it('rejects an appBaseUrl that is empty after normalization', () => {
    expect(() => validateConfig({ ...valid, appBaseUrl: '/' })).toThrow(ConfigError)
  })

  it.each([
    ['all whitespace', ' '.repeat(40)],
    ['one repeated character', 'a'.repeat(40)],
  ])('rejects a session secret that is %s', (_label, secret) => {
    expect(() => validateConfig({ ...valid, sessionSecrets: [secret] })).toThrow(ConfigError)
  })

  it('accepts a high-entropy secret of sufficient length', () => {
    expect(() =>
      validateConfig({ ...valid, sessionSecrets: ['xK9$mQ2#vL7@pR4!wN8&zT5^yB3*cF6%'] }),
    ).not.toThrow()
  })

  it('rejects a domain containing a path', () => {
    expect(() => validateConfig({ ...valid, domain: 'acme.auth.ssojet.com/extra' })).toThrow(
      ConfigError,
    )
  })
})
