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
  /** Retries of rate-limited, failed (5xx) and unreachable requests. */
  retry?: RetryOptions
}

/**
 * Retry policy. A rate-limited request (429, or SSOJet's 401 with error code
 * 1030) is always safe to retry. A 5xx answer or a network failure is retried
 * only for GET, PUT and DELETE, which SSOJet treats as idempotent: a POST may
 * already have taken effect, so it is never repeated after one.
 */
export interface RetryOptions {
  /** Retries after the first attempt. Default 2; 0 turns retries off. */
  maxRetries?: number
  /** First backoff delay; doubles each retry, with jitter. Default 500 ms. */
  baseDelayMs?: number
  /** Upper bound of one backoff delay. Default 8 s. */
  maxDelayMs?: number
  /**
   * A `Retry-After` longer than this is not waited for: the error is thrown
   * at once. Default 60 s.
   */
  maxRetryAfterMs?: number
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
  /** Present when the endpoint returns it (`getRole`, `listMemberRoles`). */
  permissionIds?: string[]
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

export interface UserIdentity {
  id?: string
  provider?: string
  firstName?: string
  lastName?: string
  createdAt?: string
  modifiedAt?: string
}

export interface User {
  id: string
  email?: string
  phone?: string
  firstName?: string
  lastName?: string
  avatarUrl?: string
  userMetadata?: Record<string, unknown>
  identities: UserIdentity[]
  /** `manual` (created through the API or dashboard) or `sso`. */
  source?: string
  isActive: boolean
  createdAt?: string
  modifiedAt?: string
  lastLoginAt?: string
}

export interface UserPage {
  users: User[]
  /** Pass as `cursor` for the next page; undefined on the last page. */
  nextCursor?: string
}

export interface ListUsersParams {
  /** 1–500. SSOJet's default is 10. */
  limit?: number
  cursor?: string
  /** Case-insensitive substring. */
  search?: string
  /** Field `search` applies to. Default: email, first name, last name and ID. */
  searchField?: 'id' | 'email' | 'first_name' | 'last_name' | 'name'
}

export interface CreateUserParams {
  email: string
  phone?: string
  firstName?: string
  lastName?: string
  avatarUrl?: string
  userMetadata?: Record<string, unknown>
}

/** Fields to change; anything omitted keeps its current value. */
export interface UpdateUserParams {
  phone?: string
  firstName?: string
  lastName?: string
  avatarUrl?: string
  userMetadata?: Record<string, unknown>
  isActive?: boolean
}

export interface UpdateTenantParams {
  name?: string
  displayName?: string
  externalId?: string
  /** Replaces the tenant's domains. */
  domains?: string[]
  /** Replaces the tenant's metadata. Omitted: the current metadata is kept. */
  metadata?: Record<string, unknown>
  rules?: { allowProfilesOutsideTenant?: boolean }
}

export interface Passkey {
  name?: string
  signCount?: number
  lastUsedAt?: string
  createdAt?: string
}

export interface AuthenticationMethod {
  id?: string
  /** e.g. `totp`, `passkeys`, `email_otp`. */
  type?: string
  channel?: string
  isVerified: boolean
  isEnabled: boolean
  createdAt?: string
  lastAuthAt?: string
  passkeys?: Passkey[]
}

export interface AuditLogEntry {
  event: string
  ipAddress?: string
  country?: string
  city?: string
  userAgent?: string
  name?: string
  os?: string
  device?: string
  createdAt?: string
}

export interface AcceptedInvitation {
  accepted: boolean
  invitationId: string
  tenantId: string
  status: string
  loginUrl?: string
  email?: string
  memberName?: string
  tenantName?: string
}

export interface Permission {
  id: string
  name: string
  description?: string
  isActive: boolean
}

export interface CreateRoleParams {
  /** SSOJet stores it lower-cased; must be unique. */
  name: string
  description?: string
  permissionIds?: string[]
}

export interface UpdateRoleParams {
  name?: string
  description?: string
  /** Replaces the role's permissions; `[]` removes them all. */
  permissionIds?: string[]
}

export interface ScimTokenInfo {
  expiresAt?: string
  isActive: boolean
}

/**
 * A SCIM directory. The SCIM bearer tokens SSOJet returns are deliberately
 * left out: only their expiry and state are kept.
 */
export interface Directory {
  id: string
  tenantId: string
  name?: string
  provider: string
  status?: string
  scimBaseUrl?: string
  scimTokens: ScimTokenInfo[]
  lastSyncTime?: string
  tokenRotation?: { enabled: boolean; intervalDays?: number; lastRotation?: string }
  defaultRole?: { roleId?: string; roleName?: string; key?: string }
  groupRoleMappings: { groupName: string; roleId: string }[]
  createdAt?: string
  updatedAt?: string
}

export interface ScimMultiValue {
  value: string
  type?: string
  primary?: boolean
  display?: string
}

export interface DirectoryUser {
  /** The SCIM user id. */
  id: string
  directoryId: string
  userName: string
  active: boolean
  displayName?: string
  name?: {
    formatted?: string
    givenName?: string
    familyName?: string
    middleName?: string
  }
  emails: ScimMultiValue[]
  groups: ScimMultiValue[]
  roles: { id: string; name?: string; key?: string }[]
  title?: string
  locale?: string
  timezone?: string
  rawAttributes?: Record<string, unknown>
}

export interface DirectoryGroup {
  id: string
  directoryId: string
  tenantId: string
  displayName: string
  externalId?: string
  rawAttributes?: Record<string, unknown>
}

/** An IT admin portal session. The token grants admin access to the tenant's SSO setup. */
export interface AdminSession {
  /** Base URL of the admin portal (empty when the deployment has none set). */
  portalUrl: string
  /** Secret: give it only to the tenant's IT admin. Empty after revocation. */
  sessionToken: string
  expiresAt?: string
}

/** Session length: a whole number of hours, days or weeks, e.g. `2hour`, `1day`. */
export type AdminSessionDuration = `${number}${'hour' | 'day' | 'week'}`

export interface Webhook {
  id: string
  url: string
  /** Signing secret for `verifyWebhook`. Keep it server side. */
  secret: string
  events: string[]
  status: string
  isActive: boolean
  createdAt?: string
  updatedAt?: string
}

export interface WebhookTestResult {
  /** True when the endpoint answered 2xx. */
  success: boolean
  event: string
  eventId: string
  /** 0 when the endpoint could not be reached. */
  statusCode: number
  status: string
  /** First 512 bytes of the endpoint's answer. */
  responseBody: string
  durationMs: number
  error?: string
}

export interface AuditEvent {
  id: string
  name: string
  summary?: string
  sessionId?: string
  data: Record<string, unknown>
  context: {
    clientId?: string
    ipAddress?: string
    userAgent?: string
    country?: string
    city?: string
  }
  createdAt: string
}

export interface ListEventsParams {
  /** Event names, e.g. `['user.login']`. Matches any of them. */
  events?: string[]
  tenantId?: string
  userId?: string
  sessionId?: string
  status?: 'started' | 'succeeded' | 'failed' | 'timed_out'
  email?: string
  /** Free text; every word must match. */
  search?: string
  from?: Date | string
  to?: Date | string
  /** 1–100, default 25. */
  limit?: number
  cursor?: string
}

const ADMIN_SESSION_DURATION = /^[1-9]\d{0,3}(hour|day|week)$/

interface RequestOptions {
  query?: Record<string, string | number | boolean | string[] | undefined>
  body?: unknown
  /** Send no bearer token and no client_id (public endpoints). */
  anonymous?: boolean
  /** Return the body as text instead of parsing JSON. */
  text?: boolean
  /** Do not retry 5xx or network failures (the request is not idempotent). */
  noRetry?: boolean
}

const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'PUT', 'DELETE'])

type Json = Record<string, unknown>

export class SSOJetManagement {
  readonly #clientId: string
  readonly #clientSecret: string
  readonly #apiUrl: string
  readonly #scope: string
  readonly #timeoutMs: number
  readonly #retry: Required<RetryOptions>
  #token?: { value: string; expiresAt: number }
  #tokenRequest?: Promise<string>

  constructor(input: ManagementConfigInput) {
    // It holds a client secret that can act on every tenant: refuse to run
    // where the secret would be shipped to end users.
    if (isBrowser()) {
      throw new ConfigError(
        'SSOJetManagement must not run in a browser: it holds a client secret. ' +
          'Call it from your server instead.',
      )
    }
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
    this.#retry = {
      maxRetries: nonNegative(input.retry?.maxRetries, 2, 'retry.maxRetries'),
      baseDelayMs: nonNegative(input.retry?.baseDelayMs, 500, 'retry.baseDelayMs'),
      maxDelayMs: nonNegative(input.retry?.maxDelayMs, 8_000, 'retry.maxDelayMs'),
      maxRetryAfterMs: nonNegative(input.retry?.maxRetryAfterMs, 60_000, 'retry.maxRetryAfterMs'),
    }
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

  /**
   * Changes a tenant. Only the fields given are sent. SSOJet clears a
   * tenant's metadata when an update omits it, so when `metadata` is not
   * given the current value is read first and sent back unchanged.
   */
  async updateTenant(tenantId: string, params: UpdateTenantParams): Promise<Tenant> {
    const tid = id(tenantId, 'tenantId')
    const body = {
      name: params.name?.trim(),
      display_name: params.displayName,
      external_id: params.externalId,
      domains: params.domains,
      metadata: params.metadata,
      rules:
        params.rules === undefined
          ? undefined
          : { allow_profiles_outside_tenant: params.rules.allowProfilesOutsideTenant },
    }
    if (Object.values(body).every((v) => v === undefined)) {
      throw new ConfigError('updateTenant: nothing to update')
    }
    if (body.metadata === undefined) body.metadata = (await this.getTenant(tid)).metadata
    return toTenant(await this.#request('PUT', `/tenants/${tid}`, { body }))
  }

  /** Deletes a tenant and its memberships, connections and directories. */
  async deleteTenant(tenantId: string): Promise<void> {
    await this.#request('DELETE', `/tenants/${id(tenantId, 'tenantId')}`)
  }

  // ------------------------------------------------------------------ users

  /** One page of users, newest first. */
  async listUsers(params: ListUsersParams = {}): Promise<UserPage> {
    const data = await this.#request('GET', '/users', {
      query: {
        limit: params.limit,
        cursor: params.cursor,
        search: params.search,
        search_field: params.searchField,
      },
    })
    return {
      users: arrayOf(data.users).map(toUser),
      nextCursor: str(data.next_cursor) || undefined,
    }
  }

  /**
   * Every user matching `params`, fetching pages as you iterate:
   * `for await (const user of management.iterateUsers()) { ... }`.
   */
  async *iterateUsers(params: Omit<ListUsersParams, 'cursor'> = {}): AsyncGenerator<User> {
    let cursor: string | undefined
    const seen = new Set<string>()
    do {
      const page = await this.listUsers({ ...params, cursor })
      yield* page.users
      cursor = page.nextCursor
      // A cursor that repeats would loop forever: stop instead.
      if (cursor !== undefined) {
        if (seen.has(cursor)) return
        seen.add(cursor)
      }
    } while (cursor)
  }

  async getUser(userId: string): Promise<User> {
    return toUser(await this.#request('GET', `/users/${id(userId, 'userId')}`))
  }

  /** Creates a user. SSOJet stores the email lower-cased; a duplicate is a 409. */
  async createUser(params: CreateUserParams): Promise<User> {
    if (typeof params?.email !== 'string' || !params.email.trim()) {
      throw new ConfigError('createUser: email is required')
    }
    const data = await this.#request('POST', '/users', {
      body: {
        email: params.email.trim(),
        phone: params.phone,
        first_name: params.firstName,
        last_name: params.lastName,
        avatar_url: params.avatarUrl,
        user_metadata: params.userMetadata,
      },
    })
    return toUser(data)
  }

  /**
   * Changes a user. SSOJet replaces the whole profile on update (a field
   * left out is cleared), so this reads the user first and sends the
   * current values of every field you do not change. The email cannot be
   * changed.
   */
  async updateUser(userId: string, params: UpdateUserParams): Promise<User> {
    const uid = id(userId, 'userId')
    if (!params || Object.values(params).every((v) => v === undefined)) {
      throw new ConfigError('updateUser: nothing to update')
    }
    const current = await this.getUser(uid)
    const pick = <K extends keyof UpdateUserParams>(k: K) =>
      k in params && params[k] !== undefined ? params[k] : current[k]
    const data = await this.#request('PUT', `/users/${uid}`, {
      body: {
        phone: pick('phone'),
        first_name: pick('firstName'),
        last_name: pick('lastName'),
        avatar_url: pick('avatarUrl'),
        user_metadata: pick('userMetadata'),
        is_active: params.isActive,
      },
    })
    return toUser(data)
  }

  async deleteUser(userId: string): Promise<void> {
    await this.#request('DELETE', `/users/${id(userId, 'userId')}`)
  }

  /**
   * The user's roles from `GET /users/{id}/roles`. SSOJet currently answers
   * that endpoint with the user's tenants instead of roles; when it does,
   * this throws `unexpected_response` rather than return a wrong empty list.
   * Use `listMemberRoles(tenantId, userId)` for a user's roles in a tenant.
   */
  async listUserRoles(userId: string): Promise<Role[]> {
    const path = `/users/${id(userId, 'userId')}/roles`
    const data = await this.#request('GET', path)
    if (!Array.isArray(data.roles)) throw unexpected('GET', path, 'roles')
    return arrayOf(data.roles).map(toRole)
  }

  /**
   * The user's permissions from `GET /users/{id}/permissions`. Like
   * `listUserRoles`, it throws `unexpected_response` while SSOJet answers
   * that endpoint with the user's tenants.
   */
  async listUserPermissions(userId: string): Promise<Permission[]> {
    const path = `/users/${id(userId, 'userId')}/permissions`
    const data = await this.#request('GET', path)
    if (!Array.isArray(data.permissions)) throw unexpected('GET', path, 'permissions')
    return arrayOf(data.permissions).map(toPermission)
  }

  /**
   * Low-level `PUT /users/{id}/roles`. SSOJet expects the ID of the user's
   * membership row and role keys, not a tenant ID and role IDs, and skips
   * unknown keys without an error. Prefer `assignMemberRoles`.
   */
  async assignUserRoles(
    userId: string,
    params: { membershipId: string; roleKeys: string[] },
  ): Promise<User> {
    if (!Array.isArray(params?.roleKeys) || params.roleKeys.length === 0) {
      throw new ConfigError('assignUserRoles: roleKeys must not be empty')
    }
    const data = await this.#request('PUT', `/users/${id(userId, 'userId')}/roles`, {
      body: { tenant_id: id(params.membershipId, 'membershipId'), role_ids: params.roleKeys },
    })
    return toUser(data)
  }

  /** The user's MFA factors and passkeys. Secrets are never returned. */
  async listUserAuthenticationMethods(userId: string): Promise<AuthenticationMethod[]> {
    const data = await this.#request('GET', `/users/${id(userId, 'userId')}/authentication-methods`)
    return arrayOf(data.authenticators).map(toAuthenticationMethod)
  }

  /** The user's most recent sign-ins (up to 100; the API does not page this list). */
  async listUserAuditLogs(userId: string): Promise<AuditLogEntry[]> {
    const data = await this.#request('GET', `/users/${id(userId, 'userId')}/audit/logs`, {
      query: { event: 'login' },
    })
    return arrayOf(data.audit_logs).map((l) => ({
      event: str(l.event),
      ipAddress: str(l.ip_address) || undefined,
      country: str(l.country) || undefined,
      city: str(l.city) || undefined,
      userAgent: str(l.user_agent) || undefined,
      name: str(l.name) || undefined,
      os: str(l.os) || undefined,
      device: str(l.device) || undefined,
      createdAt: str(l.created_at) || undefined,
    }))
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

  /** A member's roles in a tenant, with their permission IDs. */
  async listMemberRoles(tenantId: string, userId: string): Promise<Role[]> {
    const data = await this.#request(
      'GET',
      `/tenants/${id(tenantId, 'tenantId')}/users/${id(userId, 'userId')}/roles`,
    )
    return arrayOf(data.roles).map(toRole)
  }

  /**
   * Sets a member's roles in a tenant: the list replaces the current roles.
   * SSOJet refuses to take the owner role from a tenant's last owner
   * (`last_owner`) and answers `user_not_associated` for a non-member.
   */
  async assignMemberRoles(tenantId: string, userId: string, roleIds: string[]): Promise<void> {
    await this.#request(
      'POST',
      `/tenants/${id(tenantId, 'tenantId')}/users/${id(userId, 'userId')}/roles`,
      { body: { role_ids: ids(roleIds, 'roleIds') } },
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

  /** A role with its permission IDs. */
  async getRole(roleId: string): Promise<Role> {
    return toRole(await this.#request('GET', `/roles/${id(roleId, 'roleId')}`))
  }

  async createRole(params: CreateRoleParams): Promise<Role> {
    if (typeof params?.name !== 'string' || !params.name.trim()) {
      throw new ConfigError('createRole: name is required')
    }
    const data = await this.#request('POST', '/roles', {
      body: {
        name: params.name.trim(),
        description: params.description,
        permission_ids: params.permissionIds?.map((p) => id(p, 'permissionIds')),
      },
    })
    return toRole(data)
  }

  /** Changes a role. An omitted field keeps its value. Default roles cannot be changed. */
  async updateRole(roleId: string, params: UpdateRoleParams): Promise<Role> {
    const rid = id(roleId, 'roleId')
    const body = {
      name: params?.name?.trim(),
      description: params?.description,
      permission_ids: params?.permissionIds?.map((p) => id(p, 'permissionIds')),
    }
    if (Object.values(body).every((v) => v === undefined)) {
      throw new ConfigError('updateRole: nothing to update')
    }
    return toRole(await this.#request('PUT', `/roles/${rid}`, { body }))
  }

  /** Deletes a role. Default roles cannot be deleted. */
  async deleteRole(roleId: string): Promise<void> {
    await this.#request('DELETE', `/roles/${id(roleId, 'roleId')}`)
  }

  /**
   * Sets a role's permissions: the list replaces the current one (`[]`
   * removes them all). SSOJet silently drops IDs of unknown permissions, so
   * check `permissionIds` on the returned role.
   */
  async assignRolePermissions(roleId: string, permissionIds: string[]): Promise<Role> {
    if (!Array.isArray(permissionIds)) {
      throw new ConfigError('assignRolePermissions: permissionIds must be an array')
    }
    const data = await this.#request('PUT', '/roles/assignpermission', {
      body: {
        id: id(roleId, 'roleId'),
        permission_ids: permissionIds.map((p) => id(p, 'permissionIds')),
      },
    })
    return toRole(data)
  }

  // ------------------------------------------------------------ permissions

  /** Permissions, newest first. `limit` 1–50, default 50. */
  async listPermissions(
    params: { limit?: number; cursor?: string } = {},
  ): Promise<{ permissions: Permission[]; nextCursor?: string }> {
    const data = await this.#request('GET', '/permissions', {
      query: { limit: params.limit, cursor: params.cursor },
    })
    return {
      permissions: arrayOf(data.permissions).map(toPermission),
      nextCursor: str(data.next_cursor) || undefined,
    }
  }

  async getPermission(permissionId: string): Promise<Permission> {
    return toPermission(
      await this.#request('GET', `/permissions/${id(permissionId, 'permissionId')}`),
    )
  }

  async createPermission(params: { name: string; description?: string }): Promise<Permission> {
    if (typeof params?.name !== 'string' || !params.name.trim()) {
      throw new ConfigError('createPermission: name is required')
    }
    const data = await this.#request('POST', '/permissions', {
      body: { name: params.name.trim(), description: params.description },
    })
    return toPermission(data)
  }

  /** Changes a permission. An omitted field keeps its value. */
  async updatePermission(
    permissionId: string,
    params: { name?: string; description?: string; isActive?: boolean },
  ): Promise<Permission> {
    const pid = id(permissionId, 'permissionId')
    const body = {
      name: params?.name?.trim(),
      description: params?.description,
      is_active: params?.isActive,
    }
    if (Object.values(body).every((v) => v === undefined)) {
      throw new ConfigError('updatePermission: nothing to update')
    }
    return toPermission(await this.#request('PUT', `/permissions/${pid}`, { body }))
  }

  async deletePermission(permissionId: string): Promise<void> {
    await this.#request('DELETE', `/permissions/${id(permissionId, 'permissionId')}`)
  }

  // ------------------------------------------------------------ directories

  /** The tenant's SCIM directories. `limit` 1–50, default 10. */
  async listDirectories(
    tenantId: string,
    params: { limit?: number; cursor?: string } = {},
  ): Promise<{ directories: Directory[]; nextCursor?: string }> {
    const data = await this.#request('GET', `/tenants/${id(tenantId, 'tenantId')}/directories`, {
      query: { limit: params.limit, cursor: params.cursor },
    })
    return {
      directories: arrayOf(data.directories).map(toDirectory),
      nextCursor: str(data.next_cursor) || undefined,
    }
  }

  async getDirectory(tenantId: string, directoryId: string): Promise<Directory> {
    return toDirectory(await this.#request('GET', this.#directoryPath(tenantId, directoryId)))
  }

  /** Users provisioned into a directory. `limit` 1–50, default 10. */
  async listDirectoryUsers(
    tenantId: string,
    directoryId: string,
    params: { limit?: number; cursor?: string } = {},
  ): Promise<{ users: DirectoryUser[]; nextCursor?: string }> {
    const data = await this.#request('GET', `${this.#directoryPath(tenantId, directoryId)}/users`, {
      query: { limit: params.limit, cursor: params.cursor },
    })
    return {
      users: arrayOf(data.users).map(toDirectoryUser),
      nextCursor: str(data.next_cursor) || undefined,
    }
  }

  async getDirectoryUser(
    tenantId: string,
    directoryId: string,
    userId: string,
  ): Promise<DirectoryUser> {
    const path = `${this.#directoryPath(tenantId, directoryId)}/users/${seg(userId, 'userId')}`
    return toDirectoryUser(await this.#request('GET', path))
  }

  /**
   * Groups of a directory: the first `limit` (1–50, default 10). The API
   * ignores its cursor for groups, so this returns one page only.
   */
  async listDirectoryGroups(
    tenantId: string,
    directoryId: string,
    params: { limit?: number } = {},
  ): Promise<DirectoryGroup[]> {
    const data = await this.#request(
      'GET',
      `${this.#directoryPath(tenantId, directoryId)}/groups`,
      { query: { limit: params.limit } },
    )
    return arrayOf(data.groups).map(toDirectoryGroup)
  }

  async getDirectoryGroup(
    tenantId: string,
    directoryId: string,
    groupId: string,
  ): Promise<DirectoryGroup> {
    const path = `${this.#directoryPath(tenantId, directoryId)}/groups/${seg(groupId, 'groupId')}`
    return toDirectoryGroup(await this.#request('GET', path))
  }

  #directoryPath(tenantId: string, directoryId: string): string {
    return `/tenants/${id(tenantId, 'tenantId')}/directories/${id(directoryId, 'directoryId')}`
  }

  // ------------------------------------------------------- IT admin portal

  /**
   * Starts an IT admin portal session for a tenant, replacing any earlier
   * one. `duration` is a whole number of hours, days or weeks (default
   * `1hour`). The returned token is a secret for the tenant's IT admin only.
   */
  async createAdminSession(
    tenantId: string,
    params: { duration?: AdminSessionDuration } = {},
  ): Promise<AdminSession> {
    const duration = params.duration ?? '1hour'
    // SSOJet turns any other unit (`1h`, `7d`) into 10 minutes without an error.
    if (!ADMIN_SESSION_DURATION.test(duration)) {
      throw new ConfigError('createAdminSession: duration must look like 2hour, 1day or 1week')
    }
    const data = await this.#request('POST', `/tenants/${id(tenantId, 'tenantId')}/admin-session`, {
      body: { duration },
    })
    return toAdminSession(data)
  }

  /** The tenant's current admin portal session. `sessionToken` is empty once revoked. */
  async getAdminSession(tenantId: string): Promise<AdminSession> {
    return toAdminSession(
      await this.#request('GET', `/tenants/${id(tenantId, 'tenantId')}/admin-session`),
    )
  }

  /** Revokes the tenant's admin portal session. */
  async deleteAdminSession(tenantId: string): Promise<void> {
    await this.#request('DELETE', `/tenants/${id(tenantId, 'tenantId')}/admin-session`)
  }

  /**
   * A fresh one-hour admin portal session, replacing any earlier one (the
   * `portal/generate_link` endpoint). It returns the portal URL and token,
   * not a ready-made link.
   */
  async generatePortalLink(tenantId: string): Promise<AdminSession> {
    // A GET that creates a session: never retried, so one call makes one session.
    return toAdminSession(
      await this.#request('GET', `/tenants/${id(tenantId, 'tenantId')}/portal/generate_link`, {
        noRetry: true,
      }),
    )
  }

  // --------------------------------------------------------------- webhooks

  /** Active webhook endpoints, with their signing secrets. */
  async listWebhooks(): Promise<Webhook[]> {
    const data = await this.#request('GET', '/project/webhooks')
    return arrayOf(data.webhooks).map(toWebhook)
  }

  /** Adds an endpoint. SSOJet generates its signing secret, returned here. */
  async createWebhook(params: { url: string; events: string[] }): Promise<Webhook> {
    const data = await this.#request('POST', '/project/webhooks', {
      body: { url: webhookUrl(params?.url), events: eventNames(params?.events) },
    })
    return toWebhook(data)
  }

  /**
   * Changes an endpoint. SSOJet replaces every field on update, so the
   * current values are read first and kept for anything you omit.
   */
  async updateWebhook(
    webhookId: string,
    params: { url?: string; events?: string[]; status?: string },
  ): Promise<Webhook> {
    const wid = id(webhookId, 'webhookId')
    if (!params || Object.values(params).every((v) => v === undefined)) {
      throw new ConfigError('updateWebhook: nothing to update')
    }
    const current = (await this.listWebhooks()).find((w) => w.id === wid)
    if (!current) {
      throw new ManagementApiError({
        status: 400,
        code: 'webhook_not_found',
        message: 'Webhook not found',
      })
    }
    const data = await this.#request('PUT', `/project/webhooks/${wid}`, {
      body: {
        url: params.url === undefined ? current.url : webhookUrl(params.url),
        events: params.events === undefined ? current.events : eventNames(params.events),
        status: params.status ?? current.status,
      },
    })
    return toWebhook(data)
  }

  async deleteWebhook(webhookId: string): Promise<void> {
    await this.#request('DELETE', `/project/webhooks/${id(webhookId, 'webhookId')}`)
  }

  /**
   * Sends a test delivery (data `{ test: true }`) and reports how the
   * endpoint answered. The default event is the webhook's first one.
   */
  async testWebhook(
    webhookId: string,
    params: { event?: string } = {},
  ): Promise<WebhookTestResult> {
    const data = await this.#request(
      'POST',
      `/project/webhooks/${id(webhookId, 'webhookId')}/test`,
      {
        body: params.event ? { event: params.event } : undefined,
      },
    )
    return {
      success: data.success === true,
      event: str(data.event),
      eventId: str(data.event_id),
      statusCode: num(data.status_code),
      status: str(data.status),
      responseBody: str(data.response_body),
      durationMs: num(data.duration_ms),
      error: str(data.error) || undefined,
    }
  }

  // ----------------------------------------------------------------- events

  /** Event log, newest first. */
  async listEvents(
    params: ListEventsParams = {},
  ): Promise<{ events: AuditEvent[]; nextCursor?: string }> {
    const data = await this.#request('GET', '/events', {
      query: { ...eventFilters(params), limit: params.limit, cursor: params.cursor },
    })
    return {
      events: arrayOf(data.events).map(toAuditEvent),
      nextCursor: str(data.next_cursor) || undefined,
    }
  }

  /** Every event matching `params`, fetching pages as you iterate. */
  async *iterateEvents(params: Omit<ListEventsParams, 'cursor'> = {}): AsyncGenerator<AuditEvent> {
    let cursor: string | undefined
    const seen = new Set<string>()
    do {
      const page = await this.listEvents({ ...params, cursor })
      yield* page.events
      cursor = page.nextCursor
      if (cursor !== undefined) {
        if (seen.has(cursor)) return
        seen.add(cursor)
      }
    } while (cursor)
  }

  async getEvent(eventId: string): Promise<AuditEvent> {
    return toAuditEvent(await this.#request('GET', `/events/${seg(eventId, 'eventId')}`))
  }

  /**
   * Events matching the filters as CSV (columns `id,name,summary,status,
   * session_id,created_at,ip_address,user_agent,data`), at most 10,000 rows.
   * Cells starting with `= + - @` are prefixed with `'` against formula
   * injection.
   */
  async exportEvents(params: Omit<ListEventsParams, 'limit' | 'cursor'> = {}): Promise<string> {
    const data = await this.#request('GET', '/events/export', {
      query: eventFilters(params),
      text: true,
    })
    return str(data.__text)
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

  /**
   * Accepts an invitation on the invitee's behalf, with the `invitation_id`
   * and `invitation_token` from the invitation link. This endpoint is public:
   * no management token is sent.
   */
  async acceptInvitation(
    tenantId: string,
    params: { invitationId: string; invitationToken: string },
  ): Promise<AcceptedInvitation> {
    if (typeof params?.invitationToken !== 'string' || !params.invitationToken) {
      throw new ConfigError('acceptInvitation: invitationToken is required')
    }
    const data = await this.#request(
      'POST',
      `/tenants/${id(tenantId, 'tenantId')}/invitations/accept`,
      {
        anonymous: true,
        body: {
          invitation_id: id(params.invitationId, 'invitationId'),
          invitation_token: params.invitationToken,
        },
      },
    )
    return {
      accepted: data.accepted === true,
      invitationId: str(data.invitation_id),
      tenantId: str(data.tenant_id),
      status: str(data.status),
      loginUrl: str(data.login_url) || undefined,
      email: str(data.email) || undefined,
      memberName: str(data.member_name) || undefined,
      tenantName: str(data.tenant_name) || undefined,
    }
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
    if (!options.anonymous) url.searchParams.set('client_id', this.#clientId)
    for (const [k, v] of Object.entries(options.query ?? {})) {
      if (Array.isArray(v)) for (const x of v) url.searchParams.append(k, x)
      else if (v !== undefined && v !== '') url.searchParams.set(k, String(v))
    }
    const body =
      options.body === undefined ? undefined : JSON.stringify(stripUndefined(options.body))
    const idempotent = IDEMPOTENT_METHODS.has(method) && !options.noRetry

    let retries = 0
    let renewedToken = false
    for (;;) {
      const headers: Record<string, string> = { accept: 'application/json' }
      if (!options.anonymous) {
        headers.authorization = `Bearer ${await this.#accessToken()}`
      }
      if (body !== undefined) headers['content-type'] = 'application/json'
      let res: Response
      try {
        res = await this.#send(url.toString(), { method, headers, body })
      } catch (e) {
        if (idempotent && retries < this.#retry.maxRetries) {
          await sleep(this.#backoff(retries++))
          continue
        }
        throw e
      }
      if (res.ok && options.text) return { __text: await res.text() }
      const data = await readJson(res)
      if (res.ok) return data ?? {}
      // A token revoked or expired early: get a new one and retry once.
      if (
        !options.anonymous &&
        res.status === 401 &&
        !renewedToken &&
        TOKEN_ERROR_CODES.has(num(data?.error_code))
      ) {
        renewedToken = true
        this.#token = undefined
        continue
      }
      const rateLimited = res.status === 429 || num(data?.error_code) === RATE_LIMIT_ERROR_CODE
      const retryable = rateLimited || (idempotent && res.status >= 500 && res.status !== 501)
      if (retryable && retries < this.#retry.maxRetries) {
        const wait = retryAfterMs(res.headers.get('retry-after'))
        if (wait === undefined || wait <= this.#retry.maxRetryAfterMs) {
          await sleep(wait ?? this.#backoff(retries))
          retries++
          continue
        }
      }
      throw apiError(res.status, data, `${method} ${path} failed`)
    }
  }

  /** Exponential backoff with equal jitter: half fixed, half random. */
  #backoff(retry: number): number {
    const cap = Math.min(this.#retry.maxDelayMs, this.#retry.baseDelayMs * 2 ** retry)
    return cap / 2 + Math.random() * (cap / 2)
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
  const errorDescription = str(data?.error_description) || undefined
  let message = errorDescription || str(data?.error) || fallback
  if (errorCode === RATE_LIMIT_ERROR_CODE) code = 'rate_limited'
  // The last-owner refusal is a 409 with a plain-text body.
  if (status === 409 && data?.__text && /last owner|at least one owner/i.test(data.__text)) {
    code = 'last_owner'
    message = data.__text.slice(0, 500)
  }
  return new ManagementApiError({
    status,
    code,
    errorCode: errorCode || undefined,
    errorDescription,
    message,
  })
}

function id(value: string, name: string): string {
  if (typeof value !== 'string' || !ID_PATTERN.test(value)) {
    throw new ConfigError(`${name} must be an SSOJet ID (24 hex characters)`)
  }
  return value
}

/**
 * A free-form path segment, percent-encoded so it cannot add segments, a
 * query or a fragment. `.` and `..` are refused: URL parsers resolve them
 * (even percent-encoded) and they would climb out of the intended path.
 */
function seg(value: string, name: string): string {
  if (typeof value !== 'string' || value.trim() === '') {
    throw new ConfigError(`${name} is required`)
  }
  if (value === '.' || value === '..') throw new ConfigError(`${name} is not a valid ID`)
  return encodeURIComponent(value)
}

function isBrowser(): boolean {
  const g = globalThis as { window?: unknown; document?: unknown }
  return typeof g.window !== 'undefined' && typeof g.document !== 'undefined'
}

function nonNegative(value: number | undefined, fallback: number, name: string): number {
  if (value === undefined) return fallback
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    throw new ConfigError(`SSOJetManagement: ${name} must be a non-negative number`)
  }
  return value
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

/** `Retry-After` in milliseconds (delta-seconds or an HTTP date), or undefined. */
function retryAfterMs(header: string | null): number | undefined {
  if (!header) return undefined
  const value = header.trim()
  if (/^\d+$/.test(value)) return Number(value) * 1000
  const at = Date.parse(value)
  return Number.isNaN(at) ? undefined : Math.max(0, at - Date.now())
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

function stringsOf(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []
}

function objectOf(v: unknown): Record<string, unknown> | undefined {
  return v && typeof v === 'object' && !Array.isArray(v)
    ? (v as Record<string, unknown>)
    : undefined
}

function unexpected(method: string, path: string, field: string) {
  return new ManagementApiError({
    status: 200,
    code: 'unexpected_response',
    message: `${method} ${path} did not return ${field}`,
  })
}

function toUser(u: Json): User {
  return {
    id: str(u.id),
    email: str(u.email) || undefined,
    phone: str(u.phone) || undefined,
    firstName: str(u.first_name) || undefined,
    lastName: str(u.last_name) || undefined,
    avatarUrl: str(u.avatar_url) || undefined,
    userMetadata: objectOf(u.user_metadata),
    identities: arrayOf(u.identities).map((i) => ({
      id: str(i.id) || undefined,
      provider: str(i.provider) || undefined,
      firstName: str(i.first_name) || undefined,
      lastName: str(i.last_name) || undefined,
      createdAt: str(i.created_at) || undefined,
      modifiedAt: str(i.modified_at) || undefined,
    })),
    source: str(u.source) || undefined,
    // SSOJet omits is_active when it is false.
    isActive: u.is_active === true,
    createdAt: str(u.created_at) || undefined,
    modifiedAt: str(u.modified_at) || undefined,
    lastLoginAt: str(u.last_login_at) || undefined,
  }
}

function toRole(r: Json): Role {
  return {
    id: str(r.id),
    name: str(r.name),
    description: str(r.description) || undefined,
    isActive: r.is_active !== false,
    ...(Array.isArray(r.permission_ids) ? { permissionIds: stringsOf(r.permission_ids) } : {}),
  }
}

function toAuthenticationMethod(a: Json): AuthenticationMethod {
  return {
    id: str(a.authenticator_id) || undefined,
    type: str(a.authenticator_type) || undefined,
    channel: str(a.authenticator_channel) || undefined,
    isVerified: a.is_verified === true,
    isEnabled: a.is_enabled === true,
    createdAt: str(a.created_at) || undefined,
    lastAuthAt: str(a.last_auth_at) || undefined,
    // SSOJet serializes passkeys with Go field names (no JSON tags).
    ...(Array.isArray(a.passkeys)
      ? {
          passkeys: arrayOf(a.passkeys).map((p) => ({
            name: str(p.Name ?? p.name) || undefined,
            signCount:
              typeof (p.SignCount ?? p.sign_count) === 'number'
                ? ((p.SignCount ?? p.sign_count) as number)
                : undefined,
            lastUsedAt: str(p.LastUsedAt ?? p.last_used_at) || undefined,
            createdAt: str(p.CreatedAt ?? p.created_at) || undefined,
          })),
        }
      : {}),
  }
}

function toPermission(p: Json): Permission {
  return {
    id: str(p.id),
    name: str(p.name),
    description: str(p.description) || undefined,
    isActive: p.is_active !== false,
  }
}

function toDirectory(d: Json): Directory {
  const rotation = objectOf(d.token_rotation)
  const role = objectOf(d.default_role)
  return {
    id: str(d.id),
    tenantId: str(d.tenant_id),
    name: str(d.name) || undefined,
    provider: str(d.provider),
    status: str(d.status) || undefined,
    scimBaseUrl: str(d.scim_base_url) || undefined,
    // Never copy the token value itself.
    scimTokens: arrayOf(d.scim_tokens).map((t) => ({
      expiresAt: str(t.expires_at) || undefined,
      isActive: t.is_active === true,
    })),
    lastSyncTime: str(d.last_sync_time) || undefined,
    tokenRotation: rotation && {
      enabled: rotation.enabled === true,
      intervalDays: typeof rotation.interval === 'number' ? rotation.interval : undefined,
      lastRotation: str(rotation.last_rotation) || undefined,
    },
    defaultRole: role && {
      roleId: str(role.role_id) || undefined,
      roleName: str(role.role_name) || undefined,
      key: str(role.key) || undefined,
    },
    groupRoleMappings: arrayOf(d.group_role_mappings).map((m) => ({
      groupName: str(m.group_name),
      roleId: str(m.role_id),
    })),
    createdAt: str(d.created_at) || undefined,
    updatedAt: str(d.updated_at) || undefined,
  }
}

function toMultiValue(v: Json): ScimMultiValue {
  return {
    value: str(v.value),
    type: str(v.type) || undefined,
    primary: typeof v.primary === 'boolean' ? v.primary : undefined,
    display: str(v.display) || undefined,
  }
}

function toDirectoryUser(u: Json): DirectoryUser {
  const name = objectOf(u.name)
  return {
    id: str(u.id),
    directoryId: str(u.directory_id),
    userName: str(u.userName),
    active: u.active === true,
    displayName: str(u.displayName) || undefined,
    name: name && {
      formatted: str(name.formatted) || undefined,
      givenName: str(name.givenName) || undefined,
      familyName: str(name.familyName) || undefined,
      middleName: str(name.middleName) || undefined,
    },
    emails: arrayOf(u.emails).map(toMultiValue),
    groups: arrayOf(u.groups).map(toMultiValue),
    roles: arrayOf(u.roles).map((r) => ({
      id: str(r.role_id),
      name: str(r.role_name) || undefined,
      key: str(r.key) || undefined,
    })),
    title: str(u.title) || undefined,
    locale: str(u.locale) || undefined,
    timezone: str(u.timezone) || undefined,
    rawAttributes: objectOf(u.raw_attributes),
  }
}

function toDirectoryGroup(g: Json): DirectoryGroup {
  return {
    id: str(g.id),
    directoryId: str(g.directory_id),
    tenantId: str(g.tenant_id),
    displayName: str(g.displayName),
    externalId: str(g.externalId) || undefined,
    rawAttributes: objectOf(g.raw_attributes),
  }
}

function toAdminSession(d: Json): AdminSession {
  return {
    portalUrl: str(d.admin_sso_portal_url),
    sessionToken: str(d.admin_session_token),
    expiresAt: str(d.expiry_time) || undefined,
  }
}

function toWebhook(w: Json): Webhook {
  return {
    id: str(w.id),
    url: str(w.url),
    secret: str(w.secret),
    events: stringsOf(w.events),
    status: str(w.status),
    isActive: w.is_active === true,
    createdAt: str(w.created_at) || undefined,
    updatedAt: str(w.updated_at) || undefined,
  }
}

function toAuditEvent(e: Json): AuditEvent {
  const ctx = objectOf(e.context) ?? {}
  return {
    id: str(e.id),
    name: str(e.name),
    summary: str(e.summary) || undefined,
    sessionId: str(e.session_id) || undefined,
    data: objectOf(e.data) ?? {},
    context: {
      clientId: str(ctx.client_id) || undefined,
      ipAddress: str(ctx.ip_address) || undefined,
      userAgent: str(ctx.user_agent) || undefined,
      country: str(ctx.country) || undefined,
      city: str(ctx.city) || undefined,
    },
    createdAt: str(e.created_at),
  }
}

function webhookUrl(value: unknown): string {
  let parsed: URL
  try {
    parsed = new URL(String(value))
  } catch {
    throw new ConfigError('webhook url must be an absolute URL')
  }
  if (parsed.protocol !== 'https:') throw new ConfigError('webhook url must use https')
  return parsed.toString()
}

function eventNames(value: unknown): string[] {
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.some((e) => typeof e !== 'string' || !e)
  ) {
    throw new ConfigError('webhook events must be a non-empty list of event names')
  }
  return value as string[]
}

function isoTime(value: Date | string | undefined, name: string): string | undefined {
  if (value === undefined) return undefined
  const date = value instanceof Date ? value : new Date(value)
  if (Number.isNaN(date.getTime())) throw new ConfigError(`${name} is not a valid date`)
  return date.toISOString()
}

function eventFilters(p: Omit<ListEventsParams, 'limit' | 'cursor'>) {
  return {
    event: p.events,
    tenant_id: p.tenantId,
    user_id: p.userId,
    session_id: p.sessionId,
    status: p.status,
    email: p.email,
    search: p.search,
    from: isoTime(p.from, 'from'),
    to: isoTime(p.to, 'to'),
  }
}
