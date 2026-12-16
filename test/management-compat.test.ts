/**
 * Backward compatibility: the methods, constructor and errors that existed
 * in 0.3.0 must behave exactly as they did by default. New behaviour (retries)
 * is opt-in only.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ConfigError, ManagementApiError } from '../src/errors.js'
import { SSOJetManagement } from '../src/management.js'

const API = 'https://api.ssojet.test/api/v1'
const CLIENT_ID = 'cli_compat'
const T = 'aaaaaaaaaaaaaaaaaaaaaaa1'
const U = 'bbbbbbbbbbbbbbbbbbbbbbb2'
const R = 'ccccccccccccccccccccccc3'
const I = '1111111111111111111111a7'

interface Call {
  method: string
  url: URL
  headers: Headers
  body?: string
}

let calls: Call[]
let tokenCalls: number
let replies: (Response | Error)[]
let realFetch: typeof fetch

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json' } })

beforeEach(() => {
  calls = []
  tokenCalls = 0
  replies = []
  realFetch = globalThis.fetch
  globalThis.fetch = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url)
    if (url.pathname.endsWith('/oauth2/token')) {
      tokenCalls++
      return json({ access_token: `tok-${tokenCalls}`, expires_in: 3600 })
    }
    calls.push({
      method: init?.method ?? 'GET',
      url,
      headers: new Headers(init?.headers),
      body: typeof init?.body === 'string' ? init.body : undefined,
    })
    const next = replies.shift() ?? json({})
    if (next instanceof Error) throw next
    return next
  }) as typeof fetch
})
afterEach(() => {
  globalThis.fetch = realFetch
  vi.restoreAllMocks()
})

/** A client configured exactly as a 0.3.0 user would: no new options. */
function client() {
  return new SSOJetManagement({ clientId: CLIENT_ID, clientSecret: 'sk_compat', apiUrl: API })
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

const person = { email: 'a@acme.test' }
/** Every SSOJetManagement method that exists in 0.3.0. */
const existing: [string, (m: SSOJetManagement) => Promise<unknown>][] = [
  ['listTenants', (m) => m.listTenants()],
  ['getTenant', (m) => m.getTenant(T)],
  ['createTenant', (m) => m.createTenant({ name: 'acme', domains: ['acme.test'] })],
  ['listUserTenants', (m) => m.listUserTenants(U)],
  ['listMembers', (m) => m.listMembers(T)],
  ['getMemberRoles', (m) => m.getMemberRoles(T, U)],
  ['isTenantAdmin', (m) => m.isTenantAdmin(T, U)],
  ['addMembers', (m) => m.addMembers(T, [U])],
  ['removeMembers', (m) => m.removeMembers(T, [U])],
  ['listRoles', (m) => m.listRoles()],
  ['inviteMember', (m) => m.inviteMember(T, { invitee: person, inviter: person, roleIds: [R] })],
  ['listInvitations', (m) => m.listInvitations(T)],
  ['resendInvitation', (m) => m.resendInvitation(T, I)],
  ['revokeInvitation', (m) => m.revokeInvitation(T, I)],
]

describe('no retries by default', () => {
  it.each(existing)('%s makes one attempt on a 500', async (_name, call) => {
    replies.push(json({ error: 'oops', error_description: 'it broke', error_code: 0 }, 500))
    const e = await failure(call(client()))
    expect(e).toMatchObject({ status: 500, code: 'oops', message: 'it broke' })
    expect(calls).toHaveLength(1)
  })

  it.each(existing)('%s makes one attempt on a 429', async (_name, call) => {
    replies.push(json({ error: 'too_many_requests' }, 429))
    const e = await failure(call(client()))
    expect(e).toMatchObject({ status: 429, code: 'too_many_requests' })
    expect(calls).toHaveLength(1)
  })

  it.each(existing)('%s throws network_error at once', async (_name, call) => {
    replies.push(new TypeError('fetch failed'))
    const e = await failure(call(client()))
    expect(e).toMatchObject({ status: 0, code: 'network_error' })
    expect(calls).toHaveLength(1)
  })

  it('turns 401/1030 into rate_limited without retrying', async () => {
    replies.push(json({ error: 'rate_limit_exceeded', error_code: 1030 }, 401))
    const e = await failure(client().listRoles())
    expect(e).toMatchObject({ status: 401, code: 'rate_limited', errorCode: 1030 })
    expect(calls).toHaveLength(1)
  })

  it('does not sleep before throwing', async () => {
    const timer = vi.spyOn(globalThis, 'setTimeout')
    replies.push(json({ error: 'unavailable' }, 503))
    await failure(client().listRoles())
    expect(timer).not.toHaveBeenCalled()
  })

  it('still renews the token once on 401/1028, as before', async () => {
    replies.push(json({ error: 'invalid_token', error_code: 1028 }, 401), json({ roles: [] }))
    await expect(client().listRoles()).resolves.toEqual([])
    expect(tokenCalls).toBe(2)
    expect(calls).toHaveLength(2)
  })
})

describe('constructor', () => {
  it('works where window and document exist, and says nothing', () => {
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const).map((m) =>
      vi.spyOn(console, m).mockImplementation(() => {}),
    )
    const g = globalThis as Record<string, unknown>
    g.window = {}
    g.document = {}
    try {
      expect(() => client()).not.toThrow()
      expect(() => new SSOJetManagement({ clientId: 'c', clientSecret: 's' })).not.toThrow()
    } finally {
      delete g.window
      delete g.document
    }
    for (const s of spies) expect(s).not.toHaveBeenCalled()
  })

  it('makes calls normally where window and document exist', async () => {
    const g = globalThis as Record<string, unknown>
    g.window = {}
    g.document = {}
    try {
      replies.push(json({ roles: [] }))
      await expect(client().listRoles()).resolves.toEqual([])
    } finally {
      delete g.window
      delete g.document
    }
  })

  it('keeps the same validation errors', () => {
    expect(() => new SSOJetManagement({ clientId: '', clientSecret: 's' })).toThrow(
      'SSOJetManagement: clientId is required',
    )
    expect(() => new SSOJetManagement({ clientId: 'c', clientSecret: ' ' })).toThrow(
      'SSOJetManagement: clientSecret is required',
    )
    expect(
      () => new SSOJetManagement({ clientId: 'c', clientSecret: 's', apiUrl: 'http://x.test' }),
    ).toThrow('SSOJetManagement: apiUrl must use https')
  })
})

describe('errors', () => {
  it('have the same own enumerable properties and JSON as 0.3.0', async () => {
    replies.push(
      json({ error: 'invalid_tenant_id', error_description: 'bad', error_code: 4004 }, 400),
    )
    const e = await failure(client().getTenant(T))
    expect(Object.keys(e).sort()).toEqual(['code', 'errorCode', 'name', 'status'])
    expect(JSON.parse(JSON.stringify(e))).toEqual({
      code: 'invalid_tenant_id',
      name: 'ManagementApiError',
      status: 400,
      errorCode: 4004,
    })
    expect(e.message).toBe('bad')
  })

  it('falls back to "<METHOD> <path> failed" when the body says nothing', async () => {
    replies.push(new Response('', { status: 500 }))
    const e = await failure(client().listRoles())
    expect(e).toMatchObject({ status: 500, code: 'api_error', message: 'GET /roles failed' })
  })

  it('reports last_owner with the whole plain-text message', async () => {
    const text = `Cannot remove the last owner. ${'x'.repeat(600)}`
    replies.push(new Response(text, { status: 409 }))
    const e = await failure(client().removeMembers(T, [U]))
    expect(e.code).toBe('last_owner')
    expect(e.message).toBe(text)
  })

  it('does not call other 409 texts last_owner', async () => {
    replies.push(new Response('A tenant must keep at least one owner', { status: 409 }))
    const e = await failure(client().removeMembers(T, [U]))
    expect(e.code).toBe('api_error')
  })

  it('validates IDs before any request, with the same message', async () => {
    await expect(client().getTenant('../x')).rejects.toThrow(
      new ConfigError('tenantId must be an SSOJet ID (24 hex characters)'),
    )
    await expect(client().addMembers(T, [])).rejects.toThrow('userIds must not be empty')
    expect(calls).toHaveLength(0)
    expect(tokenCalls).toBe(0)
  })
})

describe('request shape', () => {
  it('sends client_id, a bearer token and the same headers, and caches the token', async () => {
    const m = client()
    replies.push(json({ roles: [] }), json({}))
    await m.listRoles()
    await m.addMembers(T, [U])
    expect(tokenCalls).toBe(1)
    const [get, post] = calls
    expect(get?.url.searchParams.get('client_id')).toBe(CLIENT_ID)
    expect(get?.url.searchParams.get('limit')).toBe('50')
    expect([...(get?.headers.keys() ?? [])].sort()).toEqual(['accept', 'authorization'])
    expect(get?.headers.get('authorization')).toBe('Bearer tok-1')
    expect(post?.method).toBe('POST')
    expect(post?.url.pathname).toBe(`/api/v1/tenants/${T}/users`)
    expect([...(post?.headers.keys() ?? [])].sort()).toEqual([
      'accept',
      'authorization',
      'content-type',
    ])
    expect(post?.body).toBe(JSON.stringify({ user_ids: [U] }))
  })

  it('sends the invitation body as before, with the email on by default', async () => {
    replies.push(json({ invitation_id: I }))
    await client().inviteMember(T, { invitee: person, inviter: person, roleIds: [R] })
    expect(JSON.parse(calls[0]?.body ?? '')).toEqual({
      invitee: { email: 'a@acme.test' },
      inviter: { email: 'a@acme.test' },
      role_ids: [R],
      send_invitation_email: true,
    })
  })

  it('revokes with the invitation ID in the query', async () => {
    await client().revokeInvitation(T, I)
    expect(calls[0]?.method).toBe('DELETE')
    expect(calls[0]?.url.searchParams.get('invitation_id')).toBe(I)
    expect(calls[0]?.body).toBeUndefined()
  })
})

describe('retries are opt-in', () => {
  it('retries only when retry.maxRetries is set', async () => {
    const m = new SSOJetManagement({
      clientId: CLIENT_ID,
      clientSecret: 'sk_compat',
      apiUrl: API,
      retry: { maxRetries: 1, baseDelayMs: 1 },
    })
    replies.push(json({ error: 'unavailable' }, 503), json({ roles: [] }))
    await expect(m.listRoles()).resolves.toEqual([])
    expect(calls).toHaveLength(2)
  })
})
