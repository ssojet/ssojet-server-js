import { describe, expect, it } from 'vitest'
import {
  CallbackError,
  ConfigError,
  DiscoveryError,
  SessionError,
  SSOJetError,
  TokenError,
} from '../src/errors.js'

describe('errors', () => {
  it('exposes a stable code and preserves instanceof', () => {
    const err = new ConfigError('missing clientId')
    expect(err).toBeInstanceOf(SSOJetError)
    expect(err).toBeInstanceOf(Error)
    expect(err.code).toBe('config_error')
    expect(err.message).toBe('missing clientId')
    expect(err.name).toBe('ConfigError')
  })

  it('assigns a distinct code per subclass', () => {
    expect(new DiscoveryError('x').code).toBe('discovery_error')
    expect(new TokenError('x').code).toBe('token_error')
    expect(new SessionError('x').code).toBe('session_error')
    expect(new CallbackError('x').code).toBe('callback_error')
  })

  it('retains the underlying cause', () => {
    const cause = new Error('socket closed')
    expect(new DiscoveryError('unreachable', { cause }).cause).toBe(cause)
  })
})
