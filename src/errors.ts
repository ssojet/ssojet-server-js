/** Base class for every error thrown by @ssojet/server-js. */
export class SSOJetError extends Error {
  readonly code: string

  constructor(code: string, message: string, options?: { cause?: unknown }) {
    super(message, options)
    this.code = code
    this.name = new.target.name
  }
}

export class ConfigError extends SSOJetError {
  constructor(message: string, options?: { cause?: unknown }) {
    super('config_error', message, options)
  }
}

export class DiscoveryError extends SSOJetError {
  constructor(message: string, options?: { cause?: unknown }) {
    super('discovery_error', message, options)
  }
}

export class TokenError extends SSOJetError {
  constructor(message: string, options?: { cause?: unknown }) {
    super('token_error', message, options)
  }
}

export class SessionError extends SSOJetError {
  constructor(message: string, options?: { cause?: unknown }) {
    super('session_error', message, options)
  }
}

/** Thrown when the IdP redirect back to us is invalid or hostile. */
export class CallbackError extends SSOJetError {
  constructor(message: string, options?: { cause?: unknown }) {
    super('callback_error', message, options)
  }
}
