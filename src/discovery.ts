import { DiscoveryError } from './errors.js'

export interface OidcMetadata {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  userinfo_endpoint?: string
  /** Absent on SSOJet today. Presence is checked at runtime, never assumed. */
  end_session_endpoint?: string
  revocation_endpoint?: string
  introspection_endpoint?: string
  code_challenge_methods_supported?: string[]
  grant_types_supported?: string[]
  scopes_supported?: string[]
  token_endpoint_auth_methods_supported?: string[]
  id_token_signing_alg_values_supported?: string[]
}

const REQUIRED_FIELDS = ['issuer', 'authorization_endpoint', 'token_endpoint', 'jwks_uri'] as const

/**
 * Per-isolate cache. Workers isolates are short-lived, so an unbounded
 * in-memory map keyed by domain is appropriate and self-limiting.
 * Holds promises, not values, so concurrent cold calls share one request.
 *
 * This cache has no TTL and is never evicted on a timer. On short-lived edge
 * isolates that's fine — the isolate itself recycles long before staleness
 * would matter. On a long-running Node/Bun/Deno process, though, entries live
 * for the lifetime of the process: if an IdP ever migrates an endpoint (token
 * endpoint URL, jwks_uri, etc.), a process that discovered the tenant before
 * the migration will not observe the change until it restarts. A soft TTL
 * (re-fetch after N minutes, keep serving the old value if the re-fetch fails)
 * would fix this and is a reasonable future improvement. Note this is
 * independent of jose's own JWKS cache (see jwks.ts), which already
 * self-expires via its `cacheMaxAge` option.
 */
const cache = new Map<string, Promise<OidcMetadata>>()

export function clearDiscoveryCache(): void {
  cache.clear()
}

/**
 * Reads and validates a tenant's discovery document. By default from
 * `https://<domain>/.well-known/openid-configuration`, expecting the issuer
 * `https://<domain>/`. Pass `location` to read an issuer with a path, such as
 * `https://<domain>/v1/` (see `SSOJetConfigInput.issuer`).
 */
export function discover(
  domain: string,
  location?: { url: string; expectedIssuer: string },
): Promise<OidcMetadata> {
  const url = location?.url ?? `https://${domain}/.well-known/openid-configuration`
  const expectedIssuer = location?.expectedIssuer ?? `https://${domain}/`
  const key = `${url} ${expectedIssuer}`
  const cached = cache.get(key)
  if (cached) return cached

  const pending = fetchMetadata(url, expectedIssuer).catch((err) => {
    // Never cache a failure: a transient 500 must not wedge this isolate.
    cache.delete(key)
    throw err
  })

  cache.set(key, pending)
  return pending
}

async function fetchMetadata(url: string, expectedIssuer: string): Promise<OidcMetadata> {
  let response: Response
  try {
    response = await fetch(url, { headers: { accept: 'application/json' } })
  } catch (cause) {
    throw new DiscoveryError(`Could not reach the discovery document at ${url}`, { cause })
  }

  if (!response.ok) {
    throw new DiscoveryError(`Discovery request to ${url} failed with HTTP ${response.status}`)
  }

  let meta: OidcMetadata
  try {
    meta = (await response.json()) as OidcMetadata
  } catch (cause) {
    throw new DiscoveryError(`Discovery document at ${url} was not valid JSON`, { cause })
  }

  for (const field of REQUIRED_FIELDS) {
    if (typeof meta[field] !== 'string' || meta[field] === '') {
      throw new DiscoveryError(`Discovery document at ${url} is missing required field "${field}"`)
    }
  }

  // OIDC Discovery §4.3: the returned issuer must match the one requested.
  if (meta.issuer !== expectedIssuer) {
    throw new DiscoveryError(
      `Discovery issuer "${meta.issuer}" does not match expected "${expectedIssuer}"`,
    )
  }

  return meta
}
