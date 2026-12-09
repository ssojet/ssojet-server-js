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
  /**
   * The exact `iss` your SSOJet tokens carry. Leave unset for almost every
   * project: it defaults to `https://<domain>/`. Set it only when the token
   * issuer differs:
   * - a project on the `/v1/` OIDC endpoints: `https://<domain>/v1/`
   *   (discovery is then read from `<issuer>.well-known/openid-configuration`);
   * - a project with a custom token issuer set in the SSOJet dashboard: that value
   *   (discovery is still read from the domain).
   */
  issuer?: string
}

export interface SSOJetConfig
  extends Required<Omit<SSOJetConfigInput, 'authorizationParams' | 'issuer'>> {
  authorizationParams: Record<string, string>
  /** The `iss` every ID token and session must carry. */
  issuer: string
  /** Issuer the discovery document must declare (OIDC Discovery 4.3). */
  discoveryIssuer: string
  /** Where the discovery document is read from. */
  discoveryUrl: string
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

  const { issuer, discoveryIssuer } = resolveIssuer(domain, input.issuer)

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
    issuer,
    discoveryIssuer,
    discoveryUrl: `${discoveryIssuer}.well-known/openid-configuration`,
  }
}

/**
 * Default: issuer and discovery are both `https://<domain>/`.
 * An issuer on the same host (e.g. `https://<domain>/v1/`) is an issuer with
 * a path: discovery lives under it and must declare it. Any other value is a
 * custom token issuer: discovery stays on the domain, and only the tokens'
 * `iss` is checked against it.
 */
function resolveIssuer(
  domain: string,
  configured: string | undefined,
): { issuer: string; discoveryIssuer: string } {
  const root = `https://${domain}/`
  if (configured === undefined) return { issuer: root, discoveryIssuer: root }
  const value = configured.trim()
  if (value === '') throw new ConfigError('issuer must not be empty when set')

  let url: URL | undefined
  try {
    url = new URL(value)
  } catch {
    url = undefined
  }
  if (url && url.host === domain) {
    if (url.protocol !== 'https:')
      throw new ConfigError('issuer on the SSOJet domain must use https')
    if (url.search || url.hash) throw new ConfigError('issuer must not contain a query or fragment')
    const withSlash = `${url.origin}${url.pathname.replace(/\/*$/, '/')}`
    return { issuer: withSlash, discoveryIssuer: withSlash }
  }
  return { issuer: value, discoveryIssuer: root }
}
