/**
 * Wire-level tests for every SSOJetManagement method: method, path, encoded
 * parameters, body and response parsing. Response bodies follow core-api's
 * handlers and models (field names, omitempty behaviour and quirks).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ConfigError, ManagementApiError } from '../src/errors.js'
import { SSOJetManagement } from '../src/management.js'

const API = 'https://api.ssojet.test/api/v1'
const CLIENT_ID = 'cli_wire_test'
const SECRET = 'sk_wire_super_secret_value'
const TOKEN = 'tok_wire_bearer_value'

const T = 'aaaaaaaaaaaaaaaaaaaaaaa1' // tenant
const U = 'bbbbbbbbbbbbbbbbbbbbbbb2' // user
const R = 'ccccccccccccccccccccccc3' // role
const P = 'ddddddddddddddddddddddd4' // permission
const D = 'eeeeeeeeeeeeeeeeeeeeeee5' // directory
const W = 'fffffffffffffffffffffff6' // webhook
const I = '1111111111111111111111a7' // invitation / membership

interface Call {
  method: string
  path: string
  url: string
  query: URLSearchParams
  headers: Headers
  body?: unknown
}

type Reply = Response | (() => Response) | Error

let calls: Call[]
let tokenCalls: number
let tokenExpiresIn: number
let replies: Reply[]
let realFetch: typeof fetch

const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  })
const apiErr = (status: number, error: string, code: number, headers?: Record<string, string>) =>
  json({ error, error_description: `${error} happened`, error_code: code }, status, headers)

beforeEach(() => {
  calls = []
  tokenCalls = 0
  tokenExpiresIn = 3600
  replies = []
  realFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
    const path = url.pathname.replace(/^\/api\/v1/, '')
    if (path === '/oauth2/token') {
      tokenCalls++
      return json({ access_token: `${TOKEN}-${tokenCalls}`, expires_in: tokenExpiresIn })
    }
    const raw = typeof init?.body === 'string' ? init.body : undefined
    calls.push({
      method: init?.method ?? 'GET',
      path,
      url: typeof input === 'string' ? input : url.href,
      query: url.searchParams,
      headers: new Headers(init?.headers),
      body: raw === undefined ? undefined : JSON.parse(raw),
    })
    const next = replies.shift() ?? json({})
    if (next instanceof Error) throw next
    return typeof next === 'function' ? next() : next
  }) as typeof fetch
})
afterEach(() => {
  globalThis.fetch = realFetch
  vi.restoreAllMocks()
})

function client(extra: Partial<ConstructorParameters<typeof SSOJetManagement>[0]> = {}) {
  return new SSOJetManagement({
    clientId: CLIENT_ID,
    clientSecret: SECRET,
    apiUrl: API,
    // Retries are off by default; these tests opt in to exercise them.
    retry: { maxRetries: 2, baseDelayMs: 1, maxDelayMs: 2 },
    ...extra,
  })
}

function reply(...r: Reply[]) {
  replies.push(...r)
}

function last(): Call {
  const c = calls[calls.length - 1]
  if (!c) throw new Error('no API call was made')
  return c
}

async function failure(p: Promise<unknown>): Promise<ManagementApiError> {
  const e = await p.then(
    () => {
      throw new Error('expected a rejection')
    },
    (x: unknown) => x,
  )
  expect(e).toBeInstanceOf(ManagementApiError)
  return e as ManagementApiError
}

const userJson = {
  id: U,
  email: 'ada@acme.test',
  first_name: 'Ada',
  last_name: 'Lovelace',
  avatar_url: 'https://img.test/a.png',
  user_metadata: { plan: 'pro' },
  identities: [{ id: 'idn1', provider: 'okta', created_at: '2026-01-01T00:00:00Z' }],
  source: 'sso',
  created_at: '2026-01-01T00:00:00Z',
  is_active: true,
  last_login_at: '2026-12-01T00:00:00Z',
}
const roleJson = {
  id: R,
  name: 'billing',
  description: 'Billing admins',
  permission_ids: [P],
  is_active: true,
}
const permissionJson = {
  id: P,
  name: 'invoices:read',
  description: 'Read invoices',
  is_active: true,
}
const webhookJson = {
  id: W,
  url: 'https://hooks.acme.test/ssojet',
  secret: 'whsecretvalue0123456789ab',
  events: ['user.created', 'user.deleted'],
  status: 'enabled',
  is_active: true,
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
}
const directoryJson = {
  id: D,
  tenant_id: T,
  name: 'Okta',
  provider: 'okta',
  scim_base_url: 'https://api.ssojet.test/scim/v2/xyz',
  scim_tokens: [
    {
      token: 'RAW-SCIM-BEARER-SECRET',
      issued_at: '0001-01-01T00:00:00Z',
      expires_at: '2027-01-01T00:00:00Z',
      is_active: true,
    },
  ],
  last_sync_time: '2026-12-10T00:00:00Z',
  token_rotation: { enabled: true, interval: 90, last_rotation: '2026-11-01T00:00:00Z' },
  default_role: { role_name: 'member', key: 'member', role_id: R },
  group_role_mappings: [{ group_name: 'Engineering', role_id: R }],
  status: 'active',
  created_at: '2026-10-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
}

// ------------------------------------------------------------------ security

describe('security', () => {
  it('does not refuse to construct where window and document exist', () => {
    const g = globalThis as Record<string, unknown>
    g.window = {}
    g.document = {}
    try {
      expect(() => client()).not.toThrow()
    } finally {
      delete g.window
      delete g.document
    }
  })

  it('runs where only window exists (Deno 1.x has window but no document)', () => {
    const g = globalThis as Record<string, unknown>
    g.window = {}
    try {
      expect(() => client()).not.toThrow()
    } finally {
      delete g.window
    }
  })

  it('never puts the secret or the token in errors and never logs', async () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => {}),
    )
    const m = client({ retry: { maxRetries: 0 } })
    reply(apiErr(400, 'invalid_tenant_id', 4004))
    const e1 = await failure(m.getTenant(T))
    reply(new TypeError('fetch failed'))
    const e2 = await failure(m.deleteTenant(T))
    for (const e of [e1, e2]) {
      const dump = `${e.message} ${e.stack} ${JSON.stringify(e)} ${String(e.cause)}`
      expect(dump).not.toContain(SECRET)
      expect(dump).not.toContain(TOKEN)
      expect(Object.keys(e)).not.toContain('headers')
      expect(Object.keys(e)).not.toContain('request')
    }
    for (const s of spies) expect(s).not.toHaveBeenCalled()
  })

  it('carries status, error key, error code and description', async () => {
    reply(apiErr(409, 'role_already_exists', 2500))
    const e = await failure(client().createRole({ name: 'x' }))
    expect(e).toMatchObject({
      status: 409,
      code: 'role_already_exists',
      errorCode: 2500,
      errorDescription: 'role_already_exists happened',
      message: 'role_already_exists happened',
    })
  })

  it('validates retry options', () => {
    expect(() => client({ retry: { maxRetries: -1 } })).toThrow(ConfigError)
    expect(() => client({ retry: { baseDelayMs: Number.NaN } })).toThrow(ConfigError)
  })
})

describe('path and query encoding', () => {
  const hostile = [
    ['../x', '..%2Fx'],
    ['../../tenants', '..%2F..%2Ftenants'],
    ['a?client_id=evil', 'a%3Fclient_id%3Devil'],
    ['a#frag', 'a%23frag'],
    ['a/b', 'a%2Fb'],
    ['événement-日本', '%C3%A9v%C3%A9nement-%E6%97%A5%E6%9C%AC'],
    ['a b&c=d', 'a%20b%26c%3Dd'],
    ['%2e%2e', '%252e%252e'],
  ] as const

  it.each(hostile)('encodes event id %j as one path segment', async (raw, encoded) => {
    reply(json({ id: raw, name: 'x', data: {}, created_at: '' }))
    await client().getEvent(raw)
    const c = last()
    expect(c.url).toBe(`${API}/events/${encoded}?client_id=${CLIENT_ID}`)
    expect(c.path).toBe(`/events/${encoded}`)
    expect([...c.query.keys()]).toEqual(['client_id'])
    expect(c.query.get('client_id')).toBe(CLIENT_ID)
  })

  it.each(hostile)('encodes directory user and group id %j', async (raw, encoded) => {
    const m = client()
    reply(json({ id: 'u', userName: 'x', active: true }))
    await m.getDirectoryUser(T, D, raw)
    expect(last().path).toBe(`/tenants/${T}/directories/${D}/users/${encoded}`)
    reply(json({ id: 'g', displayName: 'x' }))
    await m.getDirectoryGroup(T, D, raw)
    expect(last().path).toBe(`/tenants/${T}/directories/${D}/groups/${encoded}`)
  })

  it('refuses dot segments and empty ids, which URL parsers would resolve', async () => {
    const m = client()
    for (const bad of ['.', '..', '', '   ']) {
      await expect(m.getEvent(bad)).rejects.toThrow(ConfigError)
      await expect(m.getDirectoryUser(T, D, bad)).rejects.toThrow(ConfigError)
    }
    expect(calls).toHaveLength(0)
  })

  it('refuses hostile values where SSOJet IDs are required, before any request', async () => {
    const m = client()
    for (const bad of ['../x', `${U}?x`, `${U}#`, 'é'.repeat(24), `${U}/..`]) {
      await expect(m.getUser(bad)).rejects.toThrow(ConfigError)
      await expect(m.deleteRole(bad)).rejects.toThrow(ConfigError)
      await expect(m.deleteWebhook(bad)).rejects.toThrow(ConfigError)
      await expect(m.getDirectory(T, bad)).rejects.toThrow(ConfigError)
      await expect(m.listMemberRoles(bad, U)).rejects.toThrow(ConfigError)
    }
    expect(calls).toHaveLength(0)
  })

  it('encodes query values', async () => {
    reply(json({ users: [], next_cursor: '' }))
    await client().listUsers({ search: 'a&client_id=evil#x', cursor: '?/é' })
    const c = last()
    expect(c.query.get('search')).toBe('a&client_id=evil#x')
    expect(c.query.get('cursor')).toBe('?/é')
    expect(c.query.getAll('client_id')).toEqual([CLIENT_ID])
    expect(c.url).toContain('search=a%26client_id%3Devil%23x')
  })
})

// ------------------------------------------------------------- token / retry

describe('management token', () => {
  it('is sent as a bearer token and refreshed when it expires', async () => {
    let now = 1_800_000_000_000
    vi.spyOn(Date, 'now').mockImplementation(() => now)
    tokenExpiresIn = 120
    const m = client()
    await m.listWebhooks()
    await m.listWebhooks()
    expect(tokenCalls).toBe(1)
    expect(last().headers.get('authorization')).toBe(`Bearer ${TOKEN}-1`)
    now += 61_000 // inside the 60 s refresh margin
    await m.listWebhooks()
    expect(tokenCalls).toBe(2)
    expect(last().headers.get('authorization')).toBe(`Bearer ${TOKEN}-2`)
  })

  it('is renewed once on a 401 token error, then the call is retried', async () => {
    const m = client()
    reply(apiErr(401, 'invalid_token', 1028), json({ webhooks: [webhookJson] }))
    await expect(m.listWebhooks()).resolves.toHaveLength(1)
    expect(tokenCalls).toBe(2)
    expect(calls.map((c) => c.headers.get('authorization'))).toEqual([
      `Bearer ${TOKEN}-1`,
      `Bearer ${TOKEN}-2`,
    ])
  })

  it('is not renewed in a loop when the new token is refused too', async () => {
    reply(apiErr(401, 'invalid_token', 1028), apiErr(401, 'invalid_token', 1028))
    const e = await failure(client().listWebhooks())
    expect(e.status).toBe(401)
    expect(tokenCalls).toBe(2)
    expect(calls).toHaveLength(2)
  })

  it('is not renewed for a 401 that is not about the token', async () => {
    reply(apiErr(401, 'invalid_user_id', 1014))
    const e = await failure(client().getUser(U))
    expect(e.code).toBe('invalid_user_id')
    expect(tokenCalls).toBe(1)
  })
})

describe('retry policy', () => {
  it('retries 429 and SSOJet’s 401/1030 rate limit, even for POST', async () => {
    const m = client()
    reply(apiErr(429, 'too_many_requests', 0), apiErr(401, 'rate_limit_exceeded', 1030))
    reply(json(roleJson, 201))
    await expect(m.createRole({ name: 'billing' })).resolves.toMatchObject({ id: R })
    expect(calls).toHaveLength(3)
    expect(calls.every((c) => c.method === 'POST')).toBe(true)
  })

  it('retries 5xx and network errors for GET, PUT and DELETE', async () => {
    const m = client()
    reply(apiErr(503, 'unavailable', 0), new TypeError('socket hang up'), json({ webhooks: [] }))
    await expect(m.listWebhooks()).resolves.toEqual([])
    reply(apiErr(502, 'bad_gateway', 0), json({ is_deleted: true }))
    await m.deleteRole(R)
    reply(apiErr(500, 'oops', 0), json(roleJson))
    await m.updateRole(R, { description: 'x' })
    expect(calls.map((c) => c.method)).toEqual([
      'GET',
      'GET',
      'GET',
      'DELETE',
      'DELETE',
      'PUT',
      'PUT',
    ])
  })

  it('never repeats a POST after a 5xx or a network error', async () => {
    const m = client()
    reply(apiErr(500, 'oops', 0))
    expect((await failure(m.createUser({ email: 'a@b.test' }))).status).toBe(500)
    reply(new TypeError('socket hang up'))
    expect((await failure(m.createUser({ email: 'a@b.test' }))).code).toBe('network_error')
    expect(calls).toHaveLength(2)
  })

  it('does not retry the session-minting portal link GET', async () => {
    reply(apiErr(500, 'oops', 0))
    await failure(client().generatePortalLink(T))
    expect(calls).toHaveLength(1)
  })

  it('does not retry 4xx answers or 501', async () => {
    const m = client()
    reply(apiErr(400, 'invalid_tenant_id', 4004))
    await failure(m.getTenant(T))
    reply(apiErr(501, 'event_search_unavailable', 4014))
    await failure(m.listEvents())
    reply(apiErr(404, 'event_not_found', 4012))
    await failure(m.getEvent('event_1'))
    expect(calls).toHaveLength(3)
  })

  it('stops after maxRetries and reports the last answer', async () => {
    const m = client({ retry: { maxRetries: 3, baseDelayMs: 1 } })
    for (let i = 0; i < 5; i++) reply(apiErr(503, 'unavailable', 0))
    const e = await failure(m.listWebhooks())
    expect(e.status).toBe(503)
    expect(calls).toHaveLength(4)
  })

  it('makes one attempt with maxRetries 0', async () => {
    reply(apiErr(429, 'slow_down', 0))
    await failure(client({ retry: { maxRetries: 0 } }).listWebhooks())
    expect(calls).toHaveLength(1)
  })

  it('backs off exponentially with jitter, bounded by maxDelayMs', async () => {
    const delays: number[] = []
    vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number) => {
      delays.push(ms ?? 0)
      fn()
      return 0
    }) as unknown as typeof setTimeout)
    const random = vi.spyOn(Math, 'random')
    const m = client({ retry: { maxRetries: 4, baseDelayMs: 100, maxDelayMs: 300 } })
    random.mockReturnValue(1)
    for (let i = 0; i < 5; i++) reply(apiErr(503, 'unavailable', 0))
    await failure(m.listWebhooks())
    expect(delays).toEqual([100, 200, 300, 300])
    delays.length = 0
    random.mockReturnValue(0)
    for (let i = 0; i < 5; i++) reply(apiErr(503, 'unavailable', 0))
    await failure(m.listWebhooks())
    expect(delays).toEqual([50, 100, 150, 150])
  })

  it('honours Retry-After in seconds and as an HTTP date', async () => {
    const delays: number[] = []
    vi.spyOn(globalThis, 'setTimeout').mockImplementation(((fn: () => void, ms?: number) => {
      delays.push(ms ?? 0)
      fn()
      return 0
    }) as unknown as typeof setTimeout)
    const m = client()
    reply(apiErr(429, 'slow_down', 0, { 'retry-after': '3' }), json({ webhooks: [] }))
    await m.listWebhooks()
    const at = new Date(Date.now() + 5_000).toUTCString()
    reply(apiErr(503, 'unavailable', 0, { 'retry-after': at }), json({ webhooks: [] }))
    await m.listWebhooks()
    expect(delays[0]).toBe(3000)
    expect(delays[1]).toBeGreaterThan(3000)
    expect(delays[1]).toBeLessThanOrEqual(5000)
  })

  it('gives up at once when Retry-After is longer than maxRetryAfterMs', async () => {
    reply(apiErr(429, 'slow_down', 0, { 'retry-after': '3600' }))
    const e = await failure(client().listWebhooks())
    expect(e.status).toBe(429)
    expect(calls).toHaveLength(1)
  })
})

// --------------------------------------------------------------------- users

describe('users', () => {
  it('lists one page with cursor, search and search_field', async () => {
    reply(json({ limit: 1, next_cursor: U, users: [userJson] }))
    const page = await client().listUsers({
      limit: 1,
      cursor: 'cccccccccccccccccccccccc',
      search: 'ada',
      searchField: 'email',
    })
    const c = last()
    expect(c.method).toBe('GET')
    expect(c.path).toBe('/users')
    expect(Object.fromEntries(c.query)).toEqual({
      client_id: CLIENT_ID,
      limit: '1',
      cursor: 'cccccccccccccccccccccccc',
      search: 'ada',
      search_field: 'email',
    })
    expect(page.nextCursor).toBe(U)
    expect(page.users[0]).toEqual({
      id: U,
      email: 'ada@acme.test',
      phone: undefined,
      firstName: 'Ada',
      lastName: 'Lovelace',
      avatarUrl: 'https://img.test/a.png',
      userMetadata: { plan: 'pro' },
      identities: [
        {
          id: 'idn1',
          provider: 'okta',
          firstName: undefined,
          lastName: undefined,
          createdAt: '2026-01-01T00:00:00Z',
          modifiedAt: undefined,
        },
      ],
      source: 'sso',
      isActive: true,
      createdAt: '2026-01-01T00:00:00Z',
      modifiedAt: undefined,
      lastLoginAt: '2026-12-01T00:00:00Z',
    })
  })

  it('reads a missing is_active (omitempty false) as inactive', async () => {
    reply(json({ users: [{ id: U, email: 'x@y.test' }], next_cursor: '' }))
    const page = await client().listUsers()
    expect(page.users[0]?.isActive).toBe(false)
    expect(page.nextCursor).toBeUndefined()
  })

  it('iterates every page, ending on an empty last page', async () => {
    const u = (n: number) => ({ ...userJson, id: `${'0'.repeat(23)}${n}` })
    reply(
      json({ users: [u(9), u(8)], next_cursor: u(8).id }),
      json({ users: [u(7), u(6)], next_cursor: u(6).id }),
      json({ users: [], next_cursor: '' }),
    )
    const ids: string[] = []
    for await (const user of client().iterateUsers({ limit: 2, search: 'acme' })) ids.push(user.id)
    expect(ids).toEqual([u(9).id, u(8).id, u(7).id, u(6).id])
    expect(calls.map((c) => c.query.get('cursor'))).toEqual([null, u(8).id, u(6).id])
    expect(
      calls.every((c) => c.query.get('limit') === '2' && c.query.get('search') === 'acme'),
    ).toBe(true)
  })

  it('iterates a single page and stops on a repeating cursor', async () => {
    reply(json({ users: [userJson], next_cursor: '' }))
    let n = 0
    for await (const _ of client().iterateUsers()) n++
    expect(n).toBe(1)
    calls = []
    reply(
      json({ users: [userJson], next_cursor: 'same' }),
      json({ users: [userJson], next_cursor: 'same' }),
      json({ users: [userJson], next_cursor: 'same' }),
    )
    n = 0
    for await (const _ of client().iterateUsers()) n++
    expect(calls).toHaveLength(2)
    expect(n).toBe(2)
  })

  it('stops fetching when the caller breaks out', async () => {
    reply(json({ users: [userJson, userJson], next_cursor: 'next' }))
    for await (const _ of client().iterateUsers()) break
    expect(calls).toHaveLength(1)
  })

  it('gets, creates and deletes a user', async () => {
    const m = client()
    reply(json(userJson))
    expect((await m.getUser(U)).email).toBe('ada@acme.test')
    expect(last()).toMatchObject({ method: 'GET', path: `/users/${U}` })

    reply(json(userJson, 201))
    await m.createUser({
      email: ' ada@acme.test ',
      firstName: 'Ada',
      userMetadata: { plan: 'pro' },
    })
    expect(last()).toMatchObject({
      method: 'POST',
      path: '/users',
      body: { email: 'ada@acme.test', first_name: 'Ada', user_metadata: { plan: 'pro' } },
    })
    expect(last().headers.get('content-type')).toBe('application/json')

    reply(json({ is_deleted: true }))
    await expect(m.deleteUser(U)).resolves.toBeUndefined()
    expect(last()).toMatchObject({ method: 'DELETE', path: `/users/${U}`, body: undefined })
  })

  it('validates createUser locally', async () => {
    await expect(client().createUser({ email: ' ' })).rejects.toThrow(ConfigError)
    expect(calls).toHaveLength(0)
  })

  it('updates by sending the full profile, keeping fields not given', async () => {
    const m = client()
    reply(json(userJson), json({ ...userJson, last_name: 'Byron' }))
    const updated = await m.updateUser(U, { lastName: 'Byron', isActive: false })
    expect(calls.map((c) => [c.method, c.path])).toEqual([
      ['GET', `/users/${U}`],
      ['PUT', `/users/${U}`],
    ])
    expect(last().body).toEqual({
      first_name: 'Ada',
      last_name: 'Byron',
      avatar_url: 'https://img.test/a.png',
      user_metadata: { plan: 'pro' },
      is_active: false,
    })
    expect(updated.lastName).toBe('Byron')
    await expect(m.updateUser(U, {})).rejects.toThrow(ConfigError)
  })

  it('lists roles and permissions when SSOJet returns them', async () => {
    const m = client()
    reply(json({ roles: [roleJson] }))
    expect(await m.listUserRoles(U)).toEqual([
      {
        id: R,
        name: 'billing',
        description: 'Billing admins',
        isActive: true,
        permissionIds: [P],
      },
    ])
    expect(last().path).toBe(`/users/${U}/roles`)
    reply(json({ permissions: [permissionJson] }))
    expect(await m.listUserPermissions(U)).toEqual([
      { id: P, name: 'invoices:read', description: 'Read invoices', isActive: true },
    ])
    expect(last().path).toBe(`/users/${U}/permissions`)
  })

  it('refuses the tenant list SSOJet currently returns for roles and permissions', async () => {
    const m = client()
    const tenants = json({ limit: 1, next_cursor: '', tenants: [{ id: T, name: 'acme' }] })
    reply(tenants)
    expect((await failure(m.listUserRoles(U))).code).toBe('unexpected_response')
    reply(json({ limit: 1, next_cursor: '', tenants: [{ id: T, name: 'acme' }] }))
    expect((await failure(m.listUserPermissions(U))).code).toBe('unexpected_response')
  })

  it('assigns roles with a membership id and role keys', async () => {
    reply(json(userJson))
    await client().assignUserRoles(U, { membershipId: I, roleKeys: ['billing', 'admin'] })
    expect(last()).toMatchObject({
      method: 'PUT',
      path: `/users/${U}/roles`,
      body: { tenant_id: I, role_ids: ['billing', 'admin'] },
    })
    await expect(client().assignUserRoles(U, { membershipId: I, roleKeys: [] })).rejects.toThrow(
      ConfigError,
    )
  })

  it('lists tenants, authentication methods and audit logs', async () => {
    const m = client()
    reply(json({ tenants: [{ id: T, name: 'acme', domains: ['acme.test'] }], next_cursor: '' }))
    expect(await m.listUserTenants(U)).toEqual([
      expect.objectContaining({ id: T, name: 'acme', domains: ['acme.test'] }),
    ])
    expect(last().path).toBe(`/users/${U}/tenants`)

    reply(
      json({
        authenticators: [
          {
            is_verified: true,
            is_enabled: true,
            authenticator_type: 'totp',
            authenticator_id: 'a1',
            created_at: '2026-01-01T00:00:00Z',
          },
          {
            is_verified: true,
            is_enabled: false,
            authenticator_type: 'passkeys',
            passkeys: [{ Name: 'MacBook', SignCount: 4, LastUsedAt: '2026-12-01T00:00:00Z' }],
          },
        ],
      }),
    )
    const methods = await m.listUserAuthenticationMethods(U)
    expect(last().path).toBe(`/users/${U}/authentication-methods`)
    expect(methods[0]).toMatchObject({ id: 'a1', type: 'totp', isVerified: true, isEnabled: true })
    expect(methods[0]).not.toHaveProperty('passkeys')
    expect(methods[1]?.passkeys).toEqual([
      { name: 'MacBook', signCount: 4, lastUsedAt: '2026-12-01T00:00:00Z', createdAt: undefined },
    ])

    reply(
      json({
        limit: 1,
        next_cursor: '',
        audit_logs: [
          {
            ip_address: '203.0.113.7',
            country: '',
            city: 'Pune',
            os: 'macOS',
            event: 'login',
            created_at: '2026-12-01T00:00:00Z',
          },
        ],
      }),
    )
    const logs = await m.listUserAuditLogs(U)
    expect(last()).toMatchObject({ path: `/users/${U}/audit/logs` })
    expect(last().query.get('event')).toBe('login')
    expect(logs).toEqual([
      {
        event: 'login',
        ipAddress: '203.0.113.7',
        country: undefined,
        city: 'Pune',
        userAgent: undefined,
        name: undefined,
        os: 'macOS',
        device: undefined,
        createdAt: '2026-12-01T00:00:00Z',
      },
    ])
  })
})

// ------------------------------------------------------------------ tenants

describe('tenants', () => {
  it('updates only the given fields and keeps the metadata SSOJet would wipe', async () => {
    const m = client()
    reply(json({ id: T, name: 'acme', domains: ['acme.test'], metadata: { tier: 'gold' } }))
    reply(json({ id: T, name: 'acme', display_name: 'Acme Inc', metadata: { tier: 'gold' } }))
    const t = await m.updateTenant(T, { displayName: 'Acme Inc' })
    expect(calls.map((c) => [c.method, c.path])).toEqual([
      ['GET', `/tenants/${T}`],
      ['PUT', `/tenants/${T}`],
    ])
    expect(last().body).toEqual({ display_name: 'Acme Inc', metadata: { tier: 'gold' } })
    expect(t.displayName).toBe('Acme Inc')
  })

  it('sends given metadata, domains and rules without a read', async () => {
    reply(json({ id: T, name: 'acme', domains: ['acme.io'] }))
    await client().updateTenant(T, {
      name: ' Acme ',
      domains: ['acme.io'],
      metadata: {},
      rules: { allowProfilesOutsideTenant: true },
    })
    expect(calls).toHaveLength(1)
    expect(last().body).toEqual({
      name: 'Acme',
      domains: ['acme.io'],
      metadata: {},
      rules: { allow_profiles_outside_tenant: true },
    })
    await expect(client().updateTenant(T, {})).rejects.toThrow(ConfigError)
  })

  it('deletes a tenant', async () => {
    reply(json({ is_deleted: true }))
    await client().deleteTenant(T)
    expect(last()).toMatchObject({ method: 'DELETE', path: `/tenants/${T}` })
  })

  it('lists and assigns member roles', async () => {
    const m = client()
    reply(json({ limit: 1, next_cursor: '', roles: [roleJson] }))
    expect(await m.listMemberRoles(T, U)).toEqual([
      expect.objectContaining({ id: R, permissionIds: [P] }),
    ])
    expect(last()).toMatchObject({ method: 'GET', path: `/tenants/${T}/users/${U}/roles` })

    reply(json({ is_updated: true }))
    await m.assignMemberRoles(T, U, [R])
    expect(last()).toMatchObject({
      method: 'POST',
      path: `/tenants/${T}/users/${U}/roles`,
      body: { role_ids: [R] },
    })
    await expect(m.assignMemberRoles(T, U, [])).rejects.toThrow(ConfigError)
  })

  it('reports the plain-text last-owner refusal on role change', async () => {
    reply(
      new Response('A tenant must keep at least one owner; you cannot remove the last owner.', {
        status: 409,
      }),
    )
    expect((await failure(client().assignMemberRoles(T, U, [R]))).code).toBe('last_owner')
  })

  it('accepts an invitation without the management token or client_id', async () => {
    reply(
      json({
        accepted: true,
        invitation_id: I,
        tenant_id: T,
        status: 'accepted',
        login_url: 'https://acme.auth.ssojet.test/login',
        email: 'new@acme.test',
        tenant_name: 'acme',
      }),
    )
    const res = await client().acceptInvitation(T, { invitationId: I, invitationToken: 'sec-ret' })
    const c = last()
    expect(c).toMatchObject({
      method: 'POST',
      path: `/tenants/${T}/invitations/accept`,
      body: { invitation_id: I, invitation_token: 'sec-ret' },
    })
    expect(c.headers.get('authorization')).toBeNull()
    expect(c.query.get('client_id')).toBeNull()
    expect(tokenCalls).toBe(0)
    expect(res).toEqual({
      accepted: true,
      invitationId: I,
      tenantId: T,
      status: 'accepted',
      loginUrl: 'https://acme.auth.ssojet.test/login',
      email: 'new@acme.test',
      memberName: undefined,
      tenantName: 'acme',
    })
    await expect(
      client().acceptInvitation(T, { invitationId: I, invitationToken: '' }),
    ).rejects.toThrow(ConfigError)
  })
})

// ----------------------------------------------------- roles and permissions

describe('roles', () => {
  it('gets, creates, updates and deletes', async () => {
    const m = client()
    reply(json(roleJson))
    expect((await m.getRole(R)).permissionIds).toEqual([P])
    expect(last()).toMatchObject({ method: 'GET', path: `/roles/${R}` })

    reply(json(roleJson, 201))
    await m.createRole({ name: ' Billing ', description: 'd', permissionIds: [P] })
    expect(last()).toMatchObject({
      method: 'POST',
      path: '/roles',
      body: { name: 'Billing', description: 'd', permission_ids: [P] },
    })

    reply(json(roleJson))
    await m.updateRole(R, { permissionIds: [] })
    expect(last()).toMatchObject({
      method: 'PUT',
      path: `/roles/${R}`,
      body: { permission_ids: [] },
    })

    reply(json({ is_deleted: true }))
    await m.deleteRole(R)
    expect(last()).toMatchObject({ method: 'DELETE', path: `/roles/${R}` })
  })

  it('validates locally', async () => {
    const m = client()
    await expect(m.createRole({ name: '' })).rejects.toThrow(ConfigError)
    await expect(m.createRole({ name: 'x', permissionIds: ['nope'] })).rejects.toThrow(ConfigError)
    await expect(m.updateRole(R, {})).rejects.toThrow(ConfigError)
    expect(calls).toHaveLength(0)
  })

  it('assigns permissions (replacing them)', async () => {
    reply(json({ ...roleJson, permission_ids: [P] }))
    const role = await client().assignRolePermissions(R, [P])
    expect(last()).toMatchObject({
      method: 'PUT',
      path: '/roles/assignpermission',
      body: { id: R, permission_ids: [P] },
    })
    expect(role.permissionIds).toEqual([P])
    reply(json({ ...roleJson, permission_ids: [] }))
    await client().assignRolePermissions(R, [])
    expect(last().body).toEqual({ id: R, permission_ids: [] })
  })
})

describe('permissions', () => {
  it('lists with a cursor, gets, creates, updates and deletes', async () => {
    const m = client()
    reply(json({ limit: 1, next_cursor: P, permissions: [permissionJson] }))
    const page = await m.listPermissions({ limit: 1, cursor: 'x' })
    expect(last().path).toBe('/permissions')
    expect(last().query.get('limit')).toBe('1')
    expect(last().query.get('cursor')).toBe('x')
    expect(page).toEqual({
      permissions: [{ id: P, name: 'invoices:read', description: 'Read invoices', isActive: true }],
      nextCursor: P,
    })

    reply(json(permissionJson))
    await m.getPermission(P)
    expect(last()).toMatchObject({ method: 'GET', path: `/permissions/${P}` })

    reply(json(permissionJson, 201))
    await m.createPermission({ name: 'invoices:read', description: 'Read invoices' })
    expect(last()).toMatchObject({
      method: 'POST',
      path: '/permissions',
      body: { name: 'invoices:read', description: 'Read invoices' },
    })

    reply(json({ ...permissionJson, is_active: false }))
    expect((await m.updatePermission(P, { isActive: false })).isActive).toBe(false)
    expect(last()).toMatchObject({
      method: 'PUT',
      path: `/permissions/${P}`,
      body: { is_active: false },
    })

    reply(json({ is_deleted: true }))
    await m.deletePermission(P)
    expect(last()).toMatchObject({ method: 'DELETE', path: `/permissions/${P}` })

    await expect(m.createPermission({ name: '' })).rejects.toThrow(ConfigError)
    await expect(m.updatePermission(P, {})).rejects.toThrow(ConfigError)
  })
})

// ---------------------------------------------------------------- directories

describe('directories', () => {
  it('lists and gets directories without exposing SCIM bearer tokens', async () => {
    const m = client()
    reply(json({ limit: 1, next_cursor: D, directories: [directoryJson] }))
    const page = await m.listDirectories(T, { limit: 1, cursor: 'c' })
    expect(last()).toMatchObject({ method: 'GET', path: `/tenants/${T}/directories` })
    expect(last().query.get('cursor')).toBe('c')
    expect(page.nextCursor).toBe(D)
    expect(page.directories[0]).toEqual({
      id: D,
      tenantId: T,
      name: 'Okta',
      provider: 'okta',
      status: 'active',
      scimBaseUrl: 'https://api.ssojet.test/scim/v2/xyz',
      scimTokens: [{ expiresAt: '2027-01-01T00:00:00Z', isActive: true }],
      lastSyncTime: '2026-12-10T00:00:00Z',
      tokenRotation: { enabled: true, intervalDays: 90, lastRotation: '2026-11-01T00:00:00Z' },
      defaultRole: { roleId: R, roleName: 'member', key: 'member' },
      groupRoleMappings: [{ groupName: 'Engineering', roleId: R }],
      createdAt: '2026-10-01T00:00:00Z',
      updatedAt: '2026-12-01T00:00:00Z',
    })
    expect(JSON.stringify(page)).not.toContain('RAW-SCIM-BEARER-SECRET')

    reply(json(directoryJson))
    const d = await m.getDirectory(T, D)
    expect(last().path).toBe(`/tenants/${T}/directories/${D}`)
    expect(JSON.stringify(d)).not.toContain('RAW-SCIM-BEARER-SECRET')
  })

  it('lists and gets directory users', async () => {
    const m = client()
    const scimUser = {
      id: 'okta-00u1',
      directory_id: D,
      schemas: null,
      userName: 'ada@acme.test',
      name: { givenName: 'Ada', familyName: 'Lovelace' },
      active: true,
      emails: [{ value: 'ada@acme.test', type: 'work', primary: true }],
      groups: [{ value: 'g1', display: 'Engineering', type: 'direct', $ref: '/Groups/g1' }],
      roles: [{ role_id: R, role_name: 'member', key: 'member' }],
      raw_attributes: { department: 'R&D' },
    }
    reply(json({ limit: 1, next_cursor: 'n1', users: [scimUser] }))
    const page = await m.listDirectoryUsers(T, D, { limit: 1 })
    expect(last().path).toBe(`/tenants/${T}/directories/${D}/users`)
    expect(page.nextCursor).toBe('n1')
    expect(page.users[0]).toMatchObject({
      id: 'okta-00u1',
      directoryId: D,
      userName: 'ada@acme.test',
      active: true,
      name: { givenName: 'Ada', familyName: 'Lovelace' },
      emails: [{ value: 'ada@acme.test', type: 'work', primary: true }],
      groups: [{ value: 'g1', display: 'Engineering', type: 'direct' }],
      roles: [{ id: R, name: 'member', key: 'member' }],
      rawAttributes: { department: 'R&D' },
    })
    reply(json(scimUser))
    await m.getDirectoryUser(T, D, 'okta-00u1')
    expect(last().path).toBe(`/tenants/${T}/directories/${D}/users/okta-00u1`)
  })

  it('lists one page of groups and gets a group', async () => {
    const m = client()
    const group = {
      id: 'g1',
      directory_id: D,
      tenant_id: T,
      displayName: 'Engineering',
      schemas: null,
    }
    reply(json({ limit: 1, next_cursor: 'g1', groups: [group] }))
    expect(await m.listDirectoryGroups(T, D, { limit: 1 })).toEqual([
      {
        id: 'g1',
        directoryId: D,
        tenantId: T,
        displayName: 'Engineering',
        externalId: undefined,
        rawAttributes: undefined,
      },
    ])
    expect(last().path).toBe(`/tenants/${T}/directories/${D}/groups`)
    expect(last().query.get('cursor')).toBeNull()
    reply(json(group))
    expect((await m.getDirectoryGroup(T, D, 'g1')).displayName).toBe('Engineering')
    expect(last().path).toBe(`/tenants/${T}/directories/${D}/groups/g1`)
  })
})

// ------------------------------------------------------------ admin portal

describe('IT admin portal', () => {
  const session = {
    admin_sso_portal_url: 'https://portal.ssojet.test',
    admin_session_token: 'v4body:envhex',
    expiry_time: '2026-12-16T12:00:00Z',
  }
  const parsed = {
    portalUrl: 'https://portal.ssojet.test',
    sessionToken: 'v4body:envhex',
    expiresAt: '2026-12-16T12:00:00Z',
  }

  it('creates (default 1hour), gets and deletes a session', async () => {
    const m = client()
    reply(json(session))
    expect(await m.createAdminSession(T)).toEqual(parsed)
    expect(last()).toMatchObject({
      method: 'POST',
      path: `/tenants/${T}/admin-session`,
      body: { duration: '1hour' },
    })
    reply(json(session))
    await m.createAdminSession(T, { duration: '2day' })
    expect(last().body).toEqual({ duration: '2day' })

    reply(json({ ...session, admin_session_token: '', expiry_time: null }))
    expect(await m.getAdminSession(T)).toEqual({
      ...parsed,
      sessionToken: '',
      expiresAt: undefined,
    })
    expect(last()).toMatchObject({ method: 'GET', path: `/tenants/${T}/admin-session` })

    reply(json({ success: true }))
    await m.deleteAdminSession(T)
    expect(last()).toMatchObject({ method: 'DELETE', path: `/tenants/${T}/admin-session` })
  })

  it('refuses durations SSOJet would silently turn into 10 minutes', async () => {
    const m = client()
    for (const bad of ['1h', '24h', '7d', '0hour', 'hour', '1 day', '1month', '-1day']) {
      await expect(m.createAdminSession(T, { duration: bad as `${number}hour` })).rejects.toThrow(
        ConfigError,
      )
    }
    expect(calls).toHaveLength(0)
  })

  it('generates a portal link', async () => {
    reply(json(session))
    expect(await client().generatePortalLink(T)).toEqual(parsed)
    expect(last()).toMatchObject({ method: 'GET', path: `/tenants/${T}/portal/generate_link` })
  })
})

// ---------------------------------------------------------------- webhooks

describe('webhooks', () => {
  const parsed = {
    id: W,
    url: 'https://hooks.acme.test/ssojet',
    secret: 'whsecretvalue0123456789ab',
    events: ['user.created', 'user.deleted'],
    status: 'enabled',
    isActive: true,
    createdAt: '2026-12-01T00:00:00Z',
    updatedAt: '2026-12-01T00:00:00Z',
  }

  it('lists, creates and deletes', async () => {
    const m = client()
    reply(json({ limit: 1, next_cursor: '', webhooks: [webhookJson] }))
    expect(await m.listWebhooks()).toEqual([parsed])
    expect(last()).toMatchObject({ method: 'GET', path: '/project/webhooks' })

    reply(json(webhookJson))
    expect(
      await m.createWebhook({ url: 'https://hooks.acme.test/ssojet', events: ['user.created'] }),
    ).toEqual(parsed)
    expect(last()).toMatchObject({
      method: 'POST',
      path: '/project/webhooks',
      body: { url: 'https://hooks.acme.test/ssojet', events: ['user.created'] },
    })

    reply(json({ is_deleted: true }))
    await m.deleteWebhook(W)
    expect(last()).toMatchObject({ method: 'DELETE', path: `/project/webhooks/${W}` })
  })

  it('validates url and events locally', async () => {
    const m = client()
    await expect(m.createWebhook({ url: 'http://hooks.test', events: ['x'] })).rejects.toThrow(
      /https/,
    )
    await expect(m.createWebhook({ url: 'not a url', events: ['x'] })).rejects.toThrow(ConfigError)
    await expect(m.createWebhook({ url: 'https://h.test', events: [] })).rejects.toThrow(
      ConfigError,
    )
    expect(calls).toHaveLength(0)
  })

  it('updates by resending current values SSOJet would otherwise blank', async () => {
    const m = client()
    reply(json({ webhooks: [webhookJson] }), json({ ...webhookJson, events: ['tenant.created'] }))
    const w = await m.updateWebhook(W, { events: ['tenant.created'] })
    expect(last()).toMatchObject({
      method: 'PUT',
      path: `/project/webhooks/${W}`,
      body: { url: webhookJson.url, events: ['tenant.created'], status: 'enabled' },
    })
    expect(w.events).toEqual(['tenant.created'])
    await expect(m.updateWebhook(W, {})).rejects.toThrow(ConfigError)
  })

  it('reports an unknown webhook on update without sending a PUT', async () => {
    reply(json({ webhooks: [] }))
    const e = await failure(client().updateWebhook(W, { status: 'disabled' }))
    expect(e.code).toBe('webhook_not_found')
    expect(calls.map((c) => c.method)).toEqual(['GET'])
  })

  it('sends a test event, with or without an event name', async () => {
    const m = client()
    const result = {
      success: false,
      event: 'user.created',
      event_id: '9b2c-uuid',
      status_code: 500,
      status: '500 Internal Server Error',
      response_body: 'boom',
      duration_ms: 42,
      error: 'endpoint answered 500',
    }
    reply(json(result))
    expect(await m.testWebhook(W, { event: 'user.created' })).toEqual({
      success: false,
      event: 'user.created',
      eventId: '9b2c-uuid',
      statusCode: 500,
      status: '500 Internal Server Error',
      responseBody: 'boom',
      durationMs: 42,
      error: 'endpoint answered 500',
    })
    expect(last()).toMatchObject({
      method: 'POST',
      path: `/project/webhooks/${W}/test`,
      body: { event: 'user.created' },
    })
    reply(json({ ...result, success: true, status_code: 200, error: undefined }))
    const ok = await m.testWebhook(W)
    expect(last().body).toBeUndefined()
    expect(ok.success).toBe(true)
    expect(ok.error).toBeUndefined()
  })
})

// ------------------------------------------------------------------- events

describe('events', () => {
  const eventJson = {
    id: 'event_0123456789abcdef0123456789abcdef',
    name: 'user.login',
    session_id: 's1',
    summary: 'Ada signed in',
    data: { status: 'succeeded', email: 'ada@acme.test' },
    context: { client_id: CLIENT_ID, ip_address: '203.0.113.7', country: 'IN' },
    created_at: '2026-12-01T00:00:00.123Z',
    updated_at: '2026-12-01T00:00:00.123Z',
  }

  it('lists with every filter, repeating event names', async () => {
    reply(json({ limit: 1, next_cursor: 'abc', events: [eventJson] }))
    const page = await client().listEvents({
      events: ['user.login', 'user.created'],
      tenantId: T,
      userId: U,
      sessionId: 's1',
      status: 'failed',
      email: 'ada@acme.test',
      search: 'ada pune',
      from: new Date('2026-12-01T00:00:00Z'),
      to: '2026-12-02T00:00:00Z',
      limit: 10,
      cursor: 'cur',
    })
    const q = last().query
    expect(last().path).toBe('/events')
    expect(q.getAll('event')).toEqual(['user.login', 'user.created'])
    expect(q.get('tenant_id')).toBe(T)
    expect(q.get('user_id')).toBe(U)
    expect(q.get('session_id')).toBe('s1')
    expect(q.get('status')).toBe('failed')
    expect(q.get('email')).toBe('ada@acme.test')
    expect(q.get('search')).toBe('ada pune')
    expect(q.get('from')).toBe('2026-12-01T00:00:00.000Z')
    expect(q.get('to')).toBe('2026-12-02T00:00:00.000Z')
    expect(q.get('limit')).toBe('10')
    expect(q.get('cursor')).toBe('cur')
    expect(page.nextCursor).toBe('abc')
    expect(page.events[0]).toEqual({
      id: eventJson.id,
      name: 'user.login',
      summary: 'Ada signed in',
      sessionId: 's1',
      data: { status: 'succeeded', email: 'ada@acme.test' },
      context: {
        clientId: CLIENT_ID,
        ipAddress: '203.0.113.7',
        userAgent: undefined,
        country: 'IN',
        city: undefined,
      },
      createdAt: '2026-12-01T00:00:00.123Z',
    })
  })

  it('rejects an invalid date before any request', async () => {
    await expect(client().listEvents({ from: 'yesterday' })).rejects.toThrow(ConfigError)
    expect(calls).toHaveLength(0)
  })

  it('iterates pages until next_cursor is empty', async () => {
    reply(json({ events: [eventJson], next_cursor: 'p2' }), json({ events: [], next_cursor: '' }))
    const names: string[] = []
    for await (const e of client().iterateEvents({ events: ['user.login'] })) names.push(e.name)
    expect(names).toEqual(['user.login'])
    expect(calls.map((c) => c.query.get('cursor'))).toEqual([null, 'p2'])
  })

  it('gets one event', async () => {
    reply(json(eventJson))
    expect((await client().getEvent(eventJson.id)).summary).toBe('Ada signed in')
    expect(last().path).toBe(`/events/${eventJson.id}`)
  })

  it('exports CSV with filters', async () => {
    const csv =
      'id,name,summary,status,session_id,created_at,ip_address,user_agent,data\nevent_1,user.login,,,,,,,{}\n'
    reply(new Response(csv, { headers: { 'content-type': 'text/csv; charset=utf-8' } }))
    expect(await client().exportEvents({ events: ['user.login'], status: 'succeeded' })).toBe(csv)
    expect(last().path).toBe('/events/export')
    expect(last().query.getAll('event')).toEqual(['user.login'])
    expect(last().query.get('status')).toBe('succeeded')
    expect(last().query.get('limit')).toBeNull()
  })

  it('reports an export error as JSON', async () => {
    reply(apiErr(404, 'event_logs_disabled', 4011))
    expect((await failure(client().exportEvents())).code).toBe('event_logs_disabled')
  })
})
