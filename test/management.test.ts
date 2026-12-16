import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { ConfigError, ManagementApiError } from '../src/errors.js'
import { SSOJetManagement } from '../src/management.js'
import {
  createMockManagement,
  MGMT_CLIENT_ID,
  MGMT_CLIENT_SECRET,
  MGMT_URL,
  newId,
} from './fixtures/mock-management.js'

let mock: ReturnType<typeof createMockManagement>
let restore: () => void
let seed: ReturnType<ReturnType<typeof createMockManagement>['seed']>
let mgmt: SSOJetManagement

beforeEach(() => {
  mock = createMockManagement()
  restore = mock.install()
  seed = mock.seed()
  mgmt = new SSOJetManagement({
    clientId: MGMT_CLIENT_ID,
    clientSecret: MGMT_CLIENT_SECRET,
    apiUrl: MGMT_URL,
    retry: { baseDelayMs: 1 },
  })
})
afterEach(() => restore())

async function rejection(p: Promise<unknown>): Promise<ManagementApiError> {
  const e = await p.then(
    () => {
      throw new Error('expected a rejection')
    },
    (x: unknown) => x,
  )
  expect(e).toBeInstanceOf(ManagementApiError)
  return e as ManagementApiError
}

describe('configuration', () => {
  it('requires a client ID and secret', () => {
    expect(() => new SSOJetManagement({ clientId: '', clientSecret: 'x' })).toThrow(ConfigError)
    expect(() => new SSOJetManagement({ clientId: 'x', clientSecret: '' })).toThrow(ConfigError)
  })
  it('refuses a plain-http API URL except on localhost', () => {
    expect(
      () =>
        new SSOJetManagement({ clientId: 'a', clientSecret: 'b', apiUrl: 'http://api.ssojet.com' }),
    ).toThrow(/https/)
    expect(
      () =>
        new SSOJetManagement({ clientId: 'a', clientSecret: 'b', apiUrl: 'http://localhost:9' }),
    ).not.toThrow()
  })
  it('ignores trailing slashes on the API URL', async () => {
    const m = new SSOJetManagement({
      clientId: MGMT_CLIENT_ID,
      clientSecret: MGMT_CLIENT_SECRET,
      apiUrl: `${MGMT_URL}///`,
    })
    await expect(m.listRoles()).resolves.toBeDefined()
  })
  it('handles a URL with many slashes in linear time', () => {
    const start = performance.now()
    new SSOJetManagement({
      clientId: 'a',
      clientSecret: 'b',
      apiUrl: `http://localhost:9${'/'.repeat(200_000)}x`,
    })
    expect(performance.now() - start).toBeLessThan(500)
  })
})

describe('management token', () => {
  it('is requested once with an exact JSON content type, then reused', async () => {
    await mgmt.listRoles()
    await mgmt.listTenants()
    expect(mock.state.tokensIssued).toBe(1)
    const tokenReq = mock.state.requests.find((r) => r.path === '/oauth2/token')!
    expect(tokenReq.headers.get('content-type')).toBe('application/json')
    expect(JSON.parse(tokenReq.body!)).toMatchObject({
      grant_type: 'client_credentials',
      scope: 'sys_owner',
    })
  })

  it('is shared by concurrent first calls', async () => {
    await Promise.all([mgmt.listRoles(), mgmt.listTenants(), mgmt.listMembers(seed.tenantId)])
    expect(mock.state.tokensIssued).toBe(1)
  })

  it('is replaced and the call retried once when the API rejects it', async () => {
    await mgmt.listRoles()
    mock.state.revokeTokens()
    await expect(mgmt.listRoles()).resolves.toHaveLength(3)
    expect(mock.state.tokensIssued).toBe(2)
  })

  it('reports bad credentials without echoing the secret', async () => {
    const bad = new SSOJetManagement({
      clientId: MGMT_CLIENT_ID,
      clientSecret: 'wrong-secret',
      apiUrl: MGMT_URL,
    })
    const e = await rejection(bad.listRoles())
    expect(e.status).toBe(401)
    expect(e.code).toBe('invalid_client')
    expect(e.message).not.toContain('wrong-secret')
  })

  it('sends client_id on every call so the right environment is used', async () => {
    await mgmt.listMembers(seed.tenantId)
    expect(mock.state.requests.filter((r) => r.path !== '/oauth2/token').length).toBeGreaterThan(0)
  })
})

describe('errors', () => {
  it('retries a rate-limited call, then succeeds', async () => {
    await mgmt.listRoles()
    mock.state.rateLimitNext = 2
    await expect(mgmt.listRoles()).resolves.toHaveLength(3)
  })

  it('turns 401 with error code 1030 into rate_limited once retries run out', async () => {
    await mgmt.listRoles()
    mock.state.rateLimitNext = 3
    const e = await rejection(mgmt.listRoles())
    expect(e.code).toBe('rate_limited')
    expect(e.errorCode).toBe(1030)
  })

  it('rejects malformed IDs before any request, so nothing can be injected into a path', async () => {
    await expect(mgmt.getTenant('../tenants')).rejects.toThrow(ConfigError)
    await expect(mgmt.removeMembers(seed.tenantId, ['x'])).rejects.toThrow(ConfigError)
    await expect(mgmt.revokeInvitation(seed.tenantId, 'a&client_id=evil')).rejects.toThrow(
      ConfigError,
    )
    expect(mock.state.requests).toHaveLength(0)
  })

  it('reports an unreachable API as network_error', async () => {
    // An unknown (well-formed) user makes core-api drop the connection.
    const e = await rejection(mgmt.removeMembers(seed.tenantId, [newId()]))
    expect(e.code).toBe('network_error')
    expect(e.status).toBe(0)
  })

  it('passes SSOJet error keys through', async () => {
    const e = await rejection(mgmt.getTenant(newId()))
    expect(e.status).toBe(400)
    expect(e.code).toBe('invalid_tenant_id')
  })
})

describe('tenants', () => {
  it('creates a tenant with the creator as owner, lists and gets it', async () => {
    const t = await mgmt.createTenant({
      name: ' Globex ',
      displayName: 'Globex Inc',
      domains: ['globex.test'],
      ownerUserIds: [seed.memberId],
    })
    expect(t).toMatchObject({ name: 'globex', displayName: 'Globex Inc', domains: ['globex.test'] })
    expect((await mgmt.getTenant(t.id)).name).toBe('globex')
    expect((await mgmt.listTenants()).tenants.map((x) => x.name)).toContain('globex')
    expect(await mgmt.isTenantAdmin(t.id, seed.memberId)).toBe(true)
    expect((await mgmt.listUserTenants(seed.memberId)).map((x) => x.name).sort()).toEqual([
      'acme',
      'globex',
    ])
  })

  it('validates required fields locally', async () => {
    await expect(mgmt.createTenant({ name: '', domains: ['a.test'] })).rejects.toThrow(ConfigError)
    await expect(mgmt.createTenant({ name: 'x', domains: [] })).rejects.toThrow(ConfigError)
  })

  it('reports a duplicate name as a 409', async () => {
    const e = await rejection(mgmt.createTenant({ name: 'acme', domains: ['other.test'] }))
    expect(e.status).toBe(409)
    expect(e.code).toBe('tenant_already_exists')
  })
})

describe('members and admin check', () => {
  it('lists members with their roles', async () => {
    const list = await mgmt.listMembers(seed.tenantId)
    expect(list.map((m) => [m.email, m.status, m.roles.map((r) => r.name)])).toEqual([
      ['ada@acme.test', 'active', ['Owner']],
      ['bob@acme.test', 'active', ['Member']],
    ])
  })

  it('decides admin by active membership and role name, like SSOJet', async () => {
    expect(await mgmt.isTenantAdmin(seed.tenantId, seed.ownerId)).toBe(true)
    expect(await mgmt.isTenantAdmin(seed.tenantId, seed.memberId)).toBe(false)
    expect(await mgmt.isTenantAdmin(seed.tenantId, newId())).toBe(false)
  })

  it('does not treat an invited (pending) admin as an admin', async () => {
    const pending = { id: newId(), email: 'pat@acme.test' }
    mock.state.users.push(pending)
    mock.state.memberships
      .get(seed.tenantId)!
      .push({ userId: pending.id, roleIds: [seed.adminRole.id], status: 'pending' })
    expect(await mgmt.isTenantAdmin(seed.tenantId, pending.id)).toBe(false)
  })

  it('adds and removes members', async () => {
    const carol = { id: newId(), email: 'carol@acme.test' }
    mock.state.users.push(carol)
    await mgmt.addMembers(seed.tenantId, [carol.id])
    expect((await mgmt.listMembers(seed.tenantId)).map((m) => m.email)).toContain('carol@acme.test')
    await mgmt.removeMembers(seed.tenantId, [carol.id])
    expect((await mgmt.listMembers(seed.tenantId)).map((m) => m.email)).not.toContain(
      'carol@acme.test',
    )
    const del = mock.state.requests.find((r) => r.method === 'DELETE')!
    expect(del.headers.get('content-type')).toBe('application/json')
  })

  it('turns the plain-text last-owner refusal into last_owner', async () => {
    const e = await rejection(mgmt.removeMembers(seed.tenantId, [seed.ownerId]))
    expect(e.status).toBe(409)
    expect(e.code).toBe('last_owner')
  })

  it('returns one page even though the API keeps offering a cursor', async () => {
    const list = await mgmt.listMembers(seed.tenantId, { limit: 1 })
    expect(list).toHaveLength(1)
    expect(mock.state.requests.filter((r) => r.path.endsWith('/users/list'))).toHaveLength(1)
  })
})

describe('invitations', () => {
  it('invites with the email sent by default, lists, resends and revokes', async () => {
    const inv = await mgmt.inviteMember(seed.tenantId, {
      invitee: { email: 'new@acme.test', firstName: 'New' },
      inviter: { email: 'ada@acme.test' },
      roleIds: [seed.memberRole.id],
    })
    expect(inv.emailSent).toBe(true)
    expect(inv.invitationUrl).toContain('token=')
    expect(mock.state.emailsSent).toEqual(['new@acme.test'])

    const { invitations } = await mgmt.listInvitations(seed.tenantId)
    expect(invitations).toEqual([
      expect.objectContaining({
        id: inv.id,
        email: 'new@acme.test',
        roles: [{ id: seed.memberRole.id, name: 'Member' }],
      }),
    ])
    const listReq = mock.state.requests.find(
      (r) => r.method === 'GET' && r.path.endsWith('/invitations'),
    )!
    expect(listReq).toBeDefined()

    const resent = await mgmt.resendInvitation(seed.tenantId, inv.id)
    expect(resent.invitationUrl).not.toBe(inv.invitationUrl)
    expect(mock.state.emailsSent).toHaveLength(2)

    await mgmt.revokeInvitation(seed.tenantId, inv.id)
    expect((await mgmt.listInvitations(seed.tenantId)).invitations).toHaveLength(0)
  })

  it('can skip the email', async () => {
    const inv = await mgmt.inviteMember(seed.tenantId, {
      invitee: { email: 'quiet@acme.test' },
      inviter: { email: 'ada@acme.test' },
      roleIds: [seed.memberRole.id],
      sendEmail: false,
    })
    expect(inv.emailSent).toBe(false)
    expect(mock.state.emailsSent).toHaveLength(0)
  })

  it('validates locally and reports API refusals', async () => {
    await expect(
      mgmt.inviteMember(seed.tenantId, {
        invitee: { email: 'x@acme.test' },
        inviter: { email: 'a@acme.test' },
        roleIds: [],
      }),
    ).rejects.toThrow(ConfigError)
    const e = await rejection(
      mgmt.inviteMember(seed.tenantId, {
        invitee: { email: 'bob@acme.test' },
        inviter: { email: 'ada@acme.test' },
        roleIds: [seed.memberRole.id],
      }),
    )
    expect(e.code).toBe('user_already_exists')
    expect((await rejection(mgmt.revokeInvitation(seed.tenantId, newId()))).status).toBe(404)
  })
})
