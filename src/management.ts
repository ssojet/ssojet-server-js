import { ConfigError, ManagementApiError } from './errors.js'

/**
 * A client for the SSOJet Management API: tenants (organizations), their
 * members, roles and invitations.
 *
 * It holds a management token (client credentials), so it is for server code
 * only. Never send the token, the client secret or an invitation URL to a
 * browser.
 *
 * Authorization is yours to enforce: a management token may act on every
 * tenant in the environment. Before acting for a signed-in user, check that
 * the user may manage the tenant (see `getMemberRoles`).
 */

export const DEFAULT_MANAGEMENT_API_URL = 'https://api.ssojet.com/api/v1'

/** Refresh the cached token this long before it expires. */
const TOKEN_REFRESH_MARGIN_SEC = 60
const DEFAULT_TIMEOUT_MS = 15_000
const ID_PATTERN = /^[0-9a-f]{24}$/
/** SSOJet answers a rate limit with 401 and this error code, not 429. */
const RATE_LIMIT_ERROR_CODE = 1030
/** Error codes that mean the token itself is bad or expired. */
const TOKEN_ERROR_CODES = new Set([1003, 1028])
/** Role names SSOJet itself treats as tenant administrators (case-insensitive). */
export const TENANT_ADMIN_ROLES = ['owner', 'admin', 'sys_owner', 'sys_admin'] as const
const ACTIVE_STATUSES = new Set(['active', 'verified'])

export interface ManagementConfigInput {
  /** Client ID of a machine-to-machine application in your SSOJet project. */
  clientId: string
  clientSecret: string
  /** Default https://api.ssojet.com/api/v1. */
  apiUrl?: string
  /** Default `sys_owner`. Use `read` for a read-only client. */
  scope?: 'sys_owner' | 'sys_admin' | 'owner' | 'admin' | 'read' | 'write'
  /** Per-request timeout. Default 15 s. */
  timeoutMs?: number
}

export interface Tenant {
  id: string
  name: string
  displayName?: string
  domains: string[]
  externalId?: string
  metadata?: Record<string, unknown>
}

export interface TenantPage {
  tenants: Tenant[]
  /** Pass as `cursor` for the next page; undefined on the last page. */
  nextCursor?: string
}

export interface Member {
  /** The user ID (the `sub` of the user's tokens). */
  id: string
  email?: string
  firstName?: string
  lastName?: string
  /** Membership status: `active`, or `pending` for an invited user. */
  status: string
  lastLoginAt?: string
  createdAt?: string
}

export interface MemberRole {
  id: string
  name: string
}

export interface MemberWithRoles extends Member {
  roles: MemberRole[]
}

export interface Role {
  id: string
  name: string
  description?: string
  isActive: boolean
}

export interface Invitation {
  id: string
  email: string
  roles: MemberRole[]
  status: string
  createdAt?: string
}

export interface CreatedInvitation {
  id: string
  tenantId: string
  email: string
  roleIds: string[]
  expiresAt?: string
  emailSent: boolean
  /**
   * The accept link, including its secret. Anyone holding it can join the
   * tenant: do not log it or send it to a browser other than the invitee's.
   */
  invitationUrl: string
}

export interface Person {
  email: string
  firstName?: string
  lastName?: string
}

export interface InviteMemberParams {
  /** Who to invite. */
  invitee: Person
  /** Who is inviting; shown in the invitation email. */
  inviter: Person
  /** At least one role ID, from `listRoles()`. */
  roleIds: string[]
  /** Default 10080 (7 days). */
  expiresInMinutes?: number
  /** Send SSOJet's invitation email. Default true. */
  sendEmail?: boolean
}

export interface CreateTenantParams {
  /** Unique; SSOJet stores it lower-cased. */
  name: string
  /** At least one email domain, e.g. `acme.com`. */
  domains: string[]
  displayName?: string
  externalId?: string
  metadata?: Record<string, unknown>
  /** Users to add as owners of the new tenant. */
  ownerUserIds?: string[]
}

interface RequestOptions {
  query?: Record<string, string | number | undefined>
  body?: unknown
}

type Json = Record<string, unknown>

export class SSOJetManagement {
  readonly #clientId: string
  readonly #clientSecret: string
  readonly #apiUrl: string
  readonly #scope: string
  readonly #timeoutMs: number
  #token?: { value: string; expiresAt: number }
  #tokenRequest?: Promise<string>

  constructor(input: ManagementConfigInput) {
    if (!input || typeof input.clientId !== 'string' || input.clientId.trim() === '') {
      throw new ConfigError('SSOJetManagement: clientId is required')
    }
    if (typeof input.clientSecret !== 'string' || input.clientSecret.trim() === '') {
      throw new ConfigError('SSOJetManagement: clientSecret is required')
    }
    const apiUrl = trimTrailingSlashes(input.apiUrl ?? DEFAULT_MANAGEMENT_API_URL)
    let parsed: URL
    try {
      parsed = new URL(apiUrl)
    } catch {
      throw new ConfigError(`SSOJetManagement: apiUrl is not a URL: ${apiUrl}`)
    }
    const local = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1'
    if (parsed.protocol !== 'https:' && !(local && parsed.protocol === 'http:')) {
      throw new ConfigError('SSOJetManagement: apiUrl must use https')
    }
    this.#clientId = input.clientId.trim()
    this.#clientSecret = input.clientSecret
    this.#apiUrl = apiUrl
    this.#scope = input.scope ?? 'sys_owner'
    this.#timeoutMs = input.timeoutMs ?? DEFAULT_TIMEOUT_MS
  }

  // ---------------------------------------------------------------- tenants

  /** Tenants in the environment, newest first. `limit` 1–500, default 50. */
  async listTenants(
    params: { limit?: number; cursor?: string; search?: string } = {},
  ): Promise<TenantPage> {
    const data = await this.#request('GET', '/tenants', {
      query: { limit: params.limit, cursor: params.cursor, search: params.search },
    })
    return {
      tenants: arrayOf(data.tenants).map(toTenant),
      nextCursor: str(data.next_cursor) || undefined,
    }
  }

  async getTenant(tenantId: string): Promise<Tenant> {
    return toTenant(await this.#request('GET', `/tenants/${id(tenantId, 'tenantId')}`))
  }

  async createTenant(params: CreateTenantParams): Promise<Tenant> {
    if (!params.name?.trim()) throw new ConfigError('createTenant: name is required')
    if (!Array.isArray(params.domains) || params.domains.length === 0) {
      throw new ConfigError('createTenant: at least one domain is required')
    }
    const data = await this.#request('POST', '/tenants', {
      body: {
        name: params.name.trim(),
        domains: params.domains,
        display_name: params.displayName,
        external_id: params.externalId,
        metadata: params.metadata,
        user_ids: params.ownerUserIds?.map((u) => id(u, 'ownerUserIds')),
      },
    })
    return toTenant(data)
  }

  /** The tenants a user belongs to. Roles are not included: see `getMemberRoles`. */
  async listUserTenants(userId: string): Promise<Tenant[]> {
    const data = await this.#request('GET', `/users/${id(userId, 'userId')}/tenants`)
    return arrayOf(data.tenants).map(toTenant)
  }

  // ---------------------------------------------------------------- members

  /**
   * Members of a tenant, with their roles. One page of up to `limit`
   * (1–50, default 50): the API does not page this list yet, so for a tenant
   * with more than 50 members only the first 50 are returned.
   */
  async listMembers(tenantId: string, params: { limit?: number } = {}): Promise<MemberWithRoles[]> {
    const data = await this.#request('GET', `/tenants/${id(tenantId, 'tenantId')}/users/list`, {
      query: { limit: params.limit ?? 50 },
    })
    return uniqueById(arrayOf(data.users).map((u) => toMemberWithRoles(u, tenantId)))
  }

  /**
   * A user's roles in a tenant, or null when the user is not an active
   * member. Use it to decide whether a signed-in user may manage the tenant.
   */
  async getMemberRoles(tenantId: string, userId: string): Promise<MemberRole[] | null> {
    const uid = id(userId, 'userId')
    const members = await this.listMembers(tenantId)
    const member = members.find((m) => m.id === uid)
    return member && ACTIVE_STATUSES.has(member.status) ? member.roles : null
  }

  /**
   * True when the user is an active member of the tenant with an owner or
   * admin role, by the same rule SSOJet applies. Invited (pending) users are
   * not admins. Do not use the `tenants` claim of a token for this: it is a
   * snapshot from sign-in and includes pending invitations.
   */
  async isTenantAdmin(tenantId: string, userId: string): Promise<boolean> {
    const roles = await this.getMemberRoles(tenantId, userId)
    return !!roles?.some((r) =>
      (TENANT_ADMIN_ROLES as readonly string[]).includes(r.name.trim().toLowerCase()),
    )
  }

  /** Adds existing users as active members, with no roles. */
  async addMembers(tenantId: string, userIds: string[]): Promise<void> {
    await this.#request('POST', `/tenants/${id(tenantId, 'tenantId')}/users`, {
      body: { user_ids: ids(userIds, 'userIds') },
    })
  }

  /**
   * Removes members (and any pending invitation of theirs). SSOJet refuses to
   * remove a tenant's last owner: that throws with code `last_owner`.
   */
  async removeMembers(tenantId: string, userIds: string[]): Promise<void> {
    await this.#request('DELETE', `/tenants/${id(tenantId, 'tenantId')}/users`, {
      body: { user_ids: ids(userIds, 'userIds') },
    })
  }

  // ------------------------------------------------------------------ roles

  /** Roles defined in the environment. `limit` 1–50. */
  async listRoles(params: { limit?: number; cursor?: string } = {}): Promise<Role[]> {
    const data = await this.#request('GET', '/roles', {
      query: { limit: params.limit ?? 50, cursor: params.cursor },
    })
    return arrayOf(data.roles).map((r) => ({
      id: str(r.id),
      name: str(r.name),
      description: str(r.description) || undefined,
      isActive: r.is_active !== false,
    }))
  }

  // ------------------------------------------------------------ invitations

  async inviteMember(tenantId: string, params: InviteMemberParams): Promise<CreatedInvitation> {
    if (!params.invitee?.email) throw new ConfigError('inviteMember: invitee.email is required')
    if (!params.inviter?.email) throw new ConfigError('inviteMember: inviter.email is required')
    const data = await this.#request('POST', `/tenants/${id(tenantId, 'tenantId')}/invitations`, {
      body: {
        invitee: person(params.invitee),
        inviter: person(params.inviter),
        role_ids: ids(params.roleIds, 'roleIds'),
        expire_in_minutes: params.expiresInMinutes,
        // SSOJet defaults this to false; this SDK defaults it to true.
        send_invitation_email: params.sendEmail ?? true,
      },
    })
    return toCreatedInvitation(data)
  }

  /** Pending invitations, newest first. Accepted and revoked ones are not listed. */
  async listInvitations(
    tenantId: string,
    params: { limit?: number; cursor?: string } = {},
  ): Promise<{ invitations: Invitation[]; nextCursor?: string }> {
    const data = await this.#request('GET', `/tenants/${id(tenantId, 'tenantId')}/invitations`, {
      query: { status: 'pending', limit: params.limit ?? 50, cursor: params.cursor },
    })
    const list = arrayOf(data.invitation ?? data.invitations).map((i) => ({
      id: str(i.id),
      email: str(i.email),
      roles: arrayOf(i.roles).map((r) => ({ id: str(r.role_id), name: str(r.role_name) })),
      status: str(i.status),
      createdAt: str(i.created_at) || undefined,
    }))
    return { invitations: list, nextCursor: str(data.next_cursor) || undefined }
  }

  /**
   * Sends the invitation email again with a new link; the old link stops
   * working. The expiry is not extended: to renew an expired invitation,
   * revoke it and invite again.
   */
  async resendInvitation(tenantId: string, invitationId: string): Promise<CreatedInvitation> {
    const data = await this.#request(
      'POST',
      `/tenants/${id(tenantId, 'tenantId')}/invitations/resend`,
      {
        body: { invitation_id: id(invitationId, 'invitationId') },
      },
    )
    return toCreatedInvitation(data)
  }

  async revokeInvitation(tenantId: string, invitationId: string): Promise<void> {
    await this.#request('DELETE', `/tenants/${id(tenantId, 'tenantId')}/invitations`, {
      query: { invitation_id: id(invitationId, 'invitationId') },
    })
  }

  // --------------------------------------------------------------- plumbing

  async #accessToken(forceNew = false): Promise<string> {
    const now = Math.floor(Date.now() / 1000)
    if (!forceNew && this.#token && this.#token.expiresAt - TOKEN_REFRESH_MARGIN_SEC > now) {
      return this.#token.value
    }
    if (!this.#tokenRequest) {
      this.#tokenRequest = this.#fetchToken().finally(() => {
        this.#tokenRequest = undefined
      })
    }
    return this.#tokenRequest
  }

  async #fetchToken(): Promise<string> {
    const res = await this.#send(`${this.#apiUrl}/oauth2/token`, {
      method: 'POST',
      // SSOJet matches this header exactly: no charset parameter.
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({
        grant_type: 'client_credentials',
        client_id: this.#clientId,
        client_secret: this.#clientSecret,
        scope: this.#scope,
      }),
    })
    const data = await readJson(res)
    if (!res.ok || typeof data?.access_token !== 'string' || data.access_token === '') {
      throw apiError(res.status, data, 'Could not get a management token')
    }
    const expiresIn =
      typeof data.expires_in === 'number' && data.expires_in > 0 ? data.expires_in : 3600
    this.#token = { value: data.access_token, expiresAt: Math.floor(Date.now() / 1000) + expiresIn }
    return data.access_token
  }

  async #request(method: string, path: string, options: RequestOptions = {}): Promise<Json> {
    const url = new URL(this.#apiUrl + path)
    // Selects the project environment; must match the token's client.
    url.searchParams.set('client_id', this.#clientId)
    for (const [k, v] of Object.entries(options.query ?? {})) {
      if (v !== undefined && v !== '') url.searchParams.set(k, String(v))
    }
    const body =
      options.body === undefined ? undefined : JSON.stringify(stripUndefined(options.body))

    for (let attempt = 0; ; attempt++) {
      const token = await this.#accessToken(attempt > 0)
      const headers: Record<string, string> = {
        authorization: `Bearer ${token}`,
        accept: 'application/json',
      }
      if (body !== undefined) headers['content-type'] = 'application/json'
      const res = await this.#send(url.toString(), { method, headers, body })
      const data = await readJson(res)
      if (res.ok) return data ?? {}
      // A token revoked or expired early: get a new one and retry once.
      if (res.status === 401 && attempt === 0 && TOKEN_ERROR_CODES.has(num(data?.error_code))) {
        this.#token = undefined
        continue
      }
      throw apiError(res.status, data, `${method} ${path} failed`)
    }
  }

  async #send(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetch(url, { ...init, signal: AbortSignal.timeout(this.#timeoutMs) })
    } catch (cause) {
      throw new ManagementApiError({
        status: 0,
        code: 'network_error',
        message: `Could not reach the SSOJet Management API (${new URL(url).host})`,
        cause,
      })
    }
  }
}

// ------------------------------------------------------------------ helpers

async function readJson(res: Response): Promise<(Json & { __text?: string }) | undefined> {
  const text = await res.text()
  if (!text) return undefined
  try {
    const value = JSON.parse(text)
    return value && typeof value === 'object' ? (value as Json) : { __text: text }
  } catch {
    return { __text: text }
  }
}

function apiError(
  status: number,
  data: (Json & { __text?: string }) | undefined,
  fallback: string,
) {
  const errorCode = num(data?.error_code)
  let code = str(data?.error) || 'api_error'
  let message = str(data?.error_description) || str(data?.error) || fallback
  if (errorCode === RATE_LIMIT_ERROR_CODE) code = 'rate_limited'
  // The last-owner refusal is a 409 with a plain-text body.
  if (status === 409 && data?.__text && /last owner/i.test(data.__text)) {
    code = 'last_owner'
    message = data.__text
  }
  return new ManagementApiError({ status, code, errorCode: errorCode || undefined, message })
}

function id(value: string, name: string): string {
  if (typeof value !== 'string' || !ID_PATTERN.test(value)) {
    throw new ConfigError(`${name} must be an SSOJet ID (24 hex characters)`)
  }
  return value
}

function ids(values: string[], name: string): string[] {
  if (!Array.isArray(values) || values.length === 0)
    throw new ConfigError(`${name} must not be empty`)
  return values.map((v) => id(v, name))
}

function person(p: Person) {
  return { email: p.email.trim(), first_name: p.firstName, last_name: p.lastName }
}

function str(v: unknown): string {
  return typeof v === 'string' ? v : ''
}

function num(v: unknown): number {
  return typeof v === 'number' ? v : 0
}

function arrayOf(v: unknown): Json[] {
  return Array.isArray(v) ? v.filter((x): x is Json => !!x && typeof x === 'object') : []
}

function stripUndefined(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(stripUndefined)
  if (v && typeof v === 'object') {
    return Object.fromEntries(
      Object.entries(v as Json)
        .filter(([, x]) => x !== undefined)
        .map(([k, x]) => [k, stripUndefined(x)]),
    )
  }
  return v
}

function uniqueById<T extends { id: string }>(list: T[]): T[] {
  const seen = new Set<string>()
  return list.filter((x) => {
    if (seen.has(x.id)) return false
    seen.add(x.id)
    return true
  })
}

function toTenant(t: Json): Tenant {
  return {
    id: str(t.id),
    name: str(t.name),
    displayName: str(t.display_name) || undefined,
    domains: Array.isArray(t.domains)
      ? t.domains.filter((d): d is string => typeof d === 'string')
      : [],
    externalId: str(t.external_id) || undefined,
    metadata:
      t.metadata && typeof t.metadata === 'object'
        ? (t.metadata as Record<string, unknown>)
        : undefined,
  }
}

function toMemberWithRoles(u: Json, tenantId: string): MemberWithRoles {
  const membership = arrayOf(u.tenants).find((t) => str(t.tenant_id) === tenantId)
  return {
    id: str(u.id),
    email: str(u.email) || undefined,
    firstName: str(u.first_name) || undefined,
    lastName: str(u.last_name) || undefined,
    status: str(membership?.status) || str(u.status) || 'active',
    lastLoginAt: str(u.last_login_at) || undefined,
    createdAt: str(u.created_at) || undefined,
    roles: arrayOf(membership?.roles).map((r) => ({ id: str(r.role_id), name: str(r.role_name) })),
  }
}

function toCreatedInvitation(d: Json): CreatedInvitation {
  const invitee = (d.invitee && typeof d.invitee === 'object' ? d.invitee : {}) as Json
  return {
    id: str(d.invitation_id),
    tenantId: str(d.tenant_id),
    email: str(invitee.email),
    roleIds: Array.isArray(d.role_ids)
      ? d.role_ids.filter((r): r is string => typeof r === 'string')
      : [],
    expiresAt: str(d.expires_at) || undefined,
    emailSent: d.send_invitation_email === true,
    invitationUrl: str(d.invitation_url),
  }
}

/** Linear-time `/\/+$/` replacement: the regex backtracks quadratically on many slashes. */
function trimTrailingSlashes(value: string): string {
  let end = value.length
  while (end > 0 && value.charCodeAt(end - 1) === 47) end--
  return value.slice(0, end)
}
