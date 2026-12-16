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

/**
 * A Management API request failed. `status` is the HTTP status (0 when the
 * API could not be reached), `code` SSOJet's `error` key, or one of
 * `network_error`, `rate_limited`, `last_owner` and `unexpected_response`.
 * It never carries the request's headers, token or client secret.
 */
export class ManagementApiError extends SSOJetError {
  readonly status: number
  /** SSOJet's numeric `error_code`. */
  readonly errorCode?: number
  // A private field behind a getter, so the error's own enumerable
  // properties (and its JSON) stay exactly what they were before it existed.
  readonly #errorDescription?: string

  constructor(init: {
    status: number
    code: string
    message: string
    errorCode?: number
    errorDescription?: string
    cause?: unknown
  }) {
    super(init.code, init.message, { cause: init.cause })
    this.status = init.status
    this.errorCode = init.errorCode
    this.#errorDescription = init.errorDescription
  }

  /** SSOJet's `error_description`. */
  get errorDescription(): string | undefined {
    return this.#errorDescription
  }
}

export type WebhookVerificationReason =
  | 'missing_header'
  | 'invalid_timestamp'
  | 'timestamp_too_old'
  | 'timestamp_in_future'
  | 'no_matching_signature'
  | 'invalid_payload'

/**
 * A webhook delivery failed verification. Respond with 400 and do not act on
 * it. `reason` says why; the message never contains the secret.
 */
export class WebhookVerificationError extends SSOJetError {
  readonly reason: WebhookVerificationReason

  constructor(reason: WebhookVerificationReason, message: string) {
    super('webhook_verification_failed', message)
    this.reason = reason
  }
}
