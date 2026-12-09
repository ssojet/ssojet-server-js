import { ConfigError } from './errors.js'

export interface SSOJetConfigInput {
  /** Tenant host, e.g. "acme.auth.ssojet.com". A protocol prefix is tolerated. */
  domain: string
  clientId: string
  clientSecret: string
  /** Public origin of this app, e.g. "https://myapp.com". */
  appBaseUrl: string
  /**
   * Encryption keys. Decryption tries every key; encryption always uses the first.
   * Callers must supply cryptographically-random values (e.g. `openssl rand -base64 32`).
   * Length alone is not validated as strength.
   */
  sessionSecrets: string[]
  scope?: string
  /** Extra parameters appended to the authorization request (connection, organization, prompt...). */
  authorizationParams?: Record<string, string>
  clockToleranceSec?: number
  sessionTtlSec?: number
}

export interface SSOJetConfig extends Required<Omit<SSOJetConfigInput, 'authorizationParams'>> {
  authorizationParams: Record<string, string>
  /** Canonical issuer, always with a trailing slash. */
  issuer: string
}

const DEFAULT_SCOPE = 'openid profile email offline_access'
const DEFAULT_CLOCK_TOLERANCE_SEC = 60
const DEFAULT_SESSION_TTL_SEC = 60 * 60 * 24
const MIN_SECRET_LENGTH = 32

function requireField(value: string | undefined, field: string): string {
  if (!value || value.trim() === '') {
    throw new ConfigError(`Missing required configuration: ${field}`)
  }
  return value.trim()
}

/** True if `secret` is entirely whitespace or consists of a single repeated character. */
function isDegenerateSecret(secret: string): boolean {
  if (secret.trim() === '') return true
  return new Set(secret).size === 1
}

export function validateConfig(input: SSOJetConfigInput): SSOJetConfig {
  const domain = requireField(input.domain, 'domain')
    .replace(/^https?:\/\//, '')
    .replace(/\/+$/, '')
  if (domain === '') {
    throw new ConfigError('Missing required configuration: domain')
  }
  if (domain.includes('/')) {
    throw new ConfigError('domain must not contain a path')
  }

  const appBaseUrl = requireField(input.appBaseUrl, 'appBaseUrl').replace(/\/+$/, '')
  if (appBaseUrl === '') {
    throw new ConfigError('Missing required configuration: appBaseUrl')
  }

  const secrets = input.sessionSecrets ?? []
  if (secrets.length === 0) {
    throw new ConfigError('At least one entry in sessionSecrets is required')
  }
  for (const s of secrets) {
    if (typeof s !== 'string' || s.length < MIN_SECRET_LENGTH) {
      throw new ConfigError(`Each session secret must be at least ${MIN_SECRET_LENGTH} characters`)
    }
    if (isDegenerateSecret(s)) {
      throw new ConfigError(
        'Each session secret must not be entirely whitespace or a single repeated character',
      )
    }
  }

  return {
    domain,
    clientId: requireField(input.clientId, 'clientId'),
    clientSecret: requireField(input.clientSecret, 'clientSecret'),
    appBaseUrl,
    sessionSecrets: secrets,
    scope: input.scope ?? DEFAULT_SCOPE,
    authorizationParams: input.authorizationParams ?? {},
    clockToleranceSec: input.clockToleranceSec ?? DEFAULT_CLOCK_TOLERANCE_SEC,
    sessionTtlSec: input.sessionTtlSec ?? DEFAULT_SESSION_TTL_SEC,
    issuer: `https://${domain}/`,
  }
}
