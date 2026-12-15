import { type SSOJetConfig, type SSOJetConfigInput, validateConfig } from './config.js'
import { discover, type OidcMetadata } from './discovery.js'
import { CallbackError, ConfigError, SessionError, TokenError } from './errors.js'
import { verifyIdToken } from './jwks.js'
import { type SessionData, sealSession, unsealSession } from './session.js'
import { exchangeCode, refreshTokens, type TokenSet } from './tokens.js'
import {
  createTransaction,
  sanitizeReturnTo,
  sealTransaction,
  type TransactionData,
  unsealTransaction,
} from './transaction.js'

export interface StartLoginParams {
  returnTo?: string
  authorizationParams?: Record<string, string>
}

export interface StartLoginResult {
  authorizationUrl: string
  /** Sealed value the adapter must set as the transaction cookie. */
  transactionCookie: string
}

export interface HandleCallbackParams {
  code?: string
  state?: string
  transactionCookie: string | undefined
  error?: string
  error_description?: string
}

/**
 * On success, the adapter MUST also clear the transaction cookie (the one it
 * sent as `transactionCookie` to handleCallback). This class does not do it,
 * since it never controls cookie headers directly. If left in place, the
 * value simply expires on its own after TRANSACTION_TTL_SEC, but until then
 * it is a stale, unnecessary cookie on the client.
 */
export interface HandleCallbackResult {
  session: SessionData
  /** Sealed value the adapter must set as the session cookie. */
  sessionCookie: string
  returnTo: string
}

export interface LogoutParams {
  returnTo?: string
  idToken?: string
}

export interface LogoutResult {
  redirectTo: string
  /**
   * False when the IdP advertises no end_session_endpoint. The adapter must
   * still clear local cookies; the IdP session will survive. See spec §6.
   */
  idpLogoutSupported: boolean
}

const CALLBACK_PATH = '/auth/callback'

/** Set once at module load. Callers may not override these via authorizationParams. */
const RESERVED = new Set([
  'response_type',
  'client_id',
  'redirect_uri',
  'scope',
  'state',
  'nonce',
  'code_challenge',
  'code_challenge_method',
])

export class SSOJetClient {
  readonly config: SSOJetConfig

  constructor(input: SSOJetConfigInput) {
    this.config = validateConfig(input)
  }

  private metadata(): Promise<OidcMetadata> {
    return discover(this.config.domain, {
      url: this.config.discoveryUrl,
      expectedIssuer: this.config.discoveryIssuer,
    })
  }

  get redirectUri(): string {
    return `${this.config.appBaseUrl}${CALLBACK_PATH}`
  }

  async startLogin(params: StartLoginParams = {}): Promise<StartLoginResult> {
    const meta = await this.metadata()
    const tx = await createTransaction(params.returnTo ?? '/')

    const url = new URL(meta.authorization_endpoint)
    url.searchParams.set('response_type', 'code')
    url.searchParams.set('client_id', this.config.clientId)
    url.searchParams.set('redirect_uri', this.redirectUri)
    url.searchParams.set('scope', this.config.scope)
    url.searchParams.set('state', tx.state)
    url.searchParams.set('nonce', tx.nonce)
    url.searchParams.set('code_challenge', tx.codeChallenge)
    url.searchParams.set('code_challenge_method', 'S256')

    // Per-request parameters win over configured ones.
    const merged = { ...this.config.authorizationParams, ...params.authorizationParams }
    for (const k of Object.keys(merged)) {
      if (RESERVED.has(k)) {
        throw new ConfigError(
          `authorizationParams may not override the reserved OIDC parameter "${k}"`,
        )
      }
    }
    for (const [k, v] of Object.entries(merged)) {
      url.searchParams.set(k, v)
    }

    return {
      authorizationUrl: url.toString(),
      transactionCookie: await sealTransaction(tx, this.config.sessionSecrets),
    }
  }

  /** Exposed for adapter tests; not part of a normal flow. */
  readTransaction(cookie: string): Promise<TransactionData> {
    return unsealTransaction(cookie, this.config.sessionSecrets)
  }

  async handleCallback(params: HandleCallbackParams): Promise<HandleCallbackResult> {
    // params.error / params.error_description come straight off the unauthenticated
    // callback query string — anyone can craft a redirect to this endpoint with
    // arbitrary values here. They are attacker-controllable input. Adapters MUST
    // escape/encode them (and this thrown message, which embeds them) before any
    // display to a user or inclusion in HTML/logs, to avoid injection.
    if (params.error) {
      const detail = params.error_description ? `: ${params.error_description}` : ''
      throw new CallbackError(`The identity provider returned "${params.error}"${detail}`)
    }
    if (!params.transactionCookie) {
      throw new CallbackError(
        'No login transaction cookie was present. The login may have expired or cookies may be blocked.',
      )
    }
    if (!params.code) {
      throw new CallbackError('The callback did not include an authorization code')
    }

    let tx: TransactionData
    try {
      tx = await unsealTransaction(params.transactionCookie, this.config.sessionSecrets)
    } catch (cause) {
      throw new CallbackError(
        'The login transaction cookie is invalid or has expired; the login attempt may need to be restarted',
        { cause },
      )
    }

    // CSRF check, before any network call.
    if (!params.state || params.state !== tx.state) {
      throw new CallbackError(
        'State parameter did not match the login request; the callback may be forged',
      )
    }

    const meta = await this.metadata()
    const tokens = await exchangeCode({
      tokenEndpoint: meta.token_endpoint,
      clientId: this.config.clientId,
      clientSecret: this.config.clientSecret,
      code: params.code,
      codeVerifier: tx.codeVerifier,
      redirectUri: this.redirectUri,
    })

    if (!tokens.idToken) {
      throw new TokenError(
        'Token response did not include an id_token. Ensure the "openid" scope is granted.',
      )
    }

    const user = await verifyIdToken(tokens.idToken, {
      jwksUri: meta.jwks_uri,
      // The configured issuer: equal to the discovered one unless the project
      // sets a custom token issuer (SSOJetConfigInput.issuer).
      issuer: this.config.issuer,
      audience: this.config.clientId,
      clockToleranceSec: this.config.clockToleranceSec,
      nonce: tx.nonce,
    })

    const session: SessionData = {
      user,
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
      idToken: tokens.idToken,
      expiresAt: tokens.expiresAt,
    }

    return {
      session,
      sessionCookie: await sealSession(
        session,
        this.config.sessionSecrets,
        this.config.sessionTtlSec,
      ),
      returnTo: tx.returnTo,
    }
  }

  async readSession(cookie: string): Promise<SessionData> {
    const session = await unsealSession(cookie, this.config.sessionSecrets)
    if (session.user.iss !== this.config.issuer) {
      throw new SessionError('Session was issued for a different tenant')
    }
    return session
  }

  sealSession(session: SessionData): Promise<string> {
    return sealSession(session, this.config.sessionSecrets, this.config.sessionTtlSec)
  }

  /**
   * Returns a valid access token, refreshing when it is within `skewSec` of expiry.
   * `changed` tells the adapter whether the session cookie must be rewritten.
   */
  async getAccessToken(
    session: SessionData,
    skewSec = 60,
  ): Promise<{ accessToken: string; session: SessionData; changed: boolean }> {
    const nowSec = Math.floor(Date.now() / 1000)
    if (session.expiresAt - skewSec > nowSec) {
      return { accessToken: session.accessToken, session, changed: false }
    }
    if (!session.refreshToken) {
      throw new TokenError(
        'The access token has expired and no refresh token is available. Request the "offline_access" scope to enable refresh.',
      )
    }

    const meta = await this.metadata()
    const tokens: TokenSet = await refreshTokens({
      tokenEndpoint: meta.token_endpoint,
      clientId: this.config.clientId,
      clientSecret: this.config.clientSecret,
      refreshToken: session.refreshToken,
    })

    const updated: SessionData = {
      ...session,
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken ?? session.refreshToken,
      idToken: tokens.idToken ?? session.idToken,
      expiresAt: tokens.expiresAt,
    }
    return { accessToken: updated.accessToken, session: updated, changed: true }
  }

  /**
   * SSOJet advertises no end_session_endpoint today, so this normally reports
   * idpLogoutSupported: false and the caller clears cookies locally. Because the
   * decision reads discovery at runtime, full RP-initiated logout begins working
   * automatically once the server ships the endpoint — no SDK release needed.
   */
  async logout(params: LogoutParams = {}): Promise<LogoutResult> {
    const safe = sanitizeReturnTo(params.returnTo)
    const returnUrl = `${this.config.appBaseUrl}${safe}`
    const meta = await this.metadata()

    if (!meta.end_session_endpoint) {
      return { redirectTo: returnUrl, idpLogoutSupported: false }
    }

    const url = new URL(meta.end_session_endpoint)
    url.searchParams.set('post_logout_redirect_uri', returnUrl)
    url.searchParams.set('client_id', this.config.clientId)
    if (params.idToken) url.searchParams.set('id_token_hint', params.idToken)

    return { redirectTo: url.toString(), idpLogoutSupported: true }
  }
}
