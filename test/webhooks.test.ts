import { createHmac } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { ConfigError, SSOJetError, WebhookVerificationError } from '../src/errors.js'
import * as api from '../src/index.js'
import { verifyWebhook, WEBHOOK_TOLERANCE_SECONDS } from '../src/webhooks.js'

// Known-answer vector shared with the SSOJet API's signer.
const SECRET = 'test_secret_123'
const ID = 'evt_01'
const TS = '1700000000'
const BODY =
  '{"event":"user.created","event_id":"evt_01","data":{"test":true},"created_at":"2023-11-14T22:13:20Z"}'
const SIG = 'v1,IA9oKfY9RE9LYwwleXj32iVDqy3dkIcJLaPrk2nyH4I='
const NOW = () => 1700000000 * 1000

const headers = (over: Record<string, string | string[] | undefined> = {}) => ({
  'webhook-id': ID,
  'webhook-timestamp': TS,
  'webhook-signature': SIG,
  ...over,
})

/** Independent signer (node:crypto) for building other cases. */
function sign(id: string, ts: string, body: string | Buffer, secret = SECRET) {
  const mac = createHmac('sha256', secret)
  mac.update(`${id}.${ts}.`)
  mac.update(body)
  return `v1,${mac.digest('base64')}`
}

async function reason(p: Promise<unknown>): Promise<string> {
  const e = await p.then(
    () => {
      throw new Error('expected a rejection')
    },
    (x: unknown) => x,
  )
  expect(e).toBeInstanceOf(WebhookVerificationError)
  expect(e).toBeInstanceOf(SSOJetError)
  expect((e as Error).message).not.toContain(SECRET)
  return (e as WebhookVerificationError).reason
}

describe('verifyWebhook', () => {
  it('accepts the known-answer vector and returns the parsed event', async () => {
    const event = await verifyWebhook({
      payload: BODY,
      headers: headers(),
      secret: SECRET,
      now: NOW,
    })
    expect(event).toEqual({
      event: 'user.created',
      event_id: 'evt_01',
      data: { test: true },
      created_at: '2023-11-14T22:13:20Z',
    })
  })

  it('agrees with an independent HMAC implementation', () => {
    expect(sign(ID, TS, BODY)).toBe(SIG)
  })

  it('is exported from the package entry point', () => {
    expect(api.verifyWebhook).toBe(verifyWebhook)
    expect(api.WebhookVerificationError).toBe(WebhookVerificationError)
    expect(api.WEBHOOK_TOLERANCE_SECONDS).toBe(300)
    expect(WEBHOOK_TOLERANCE_SECONDS).toBe(300)
  })

  it('accepts a Buffer, a Uint8Array and an ArrayBuffer body', async () => {
    const buf = Buffer.from(BODY)
    const u8 = new TextEncoder().encode(BODY)
    for (const payload of [buf, u8, u8.slice().buffer]) {
      await expect(
        verifyWebhook({ payload, headers: headers(), secret: SECRET, now: NOW }),
      ).resolves.toMatchObject({ event_id: 'evt_01' })
    }
  })

  it('signs the exact bytes, including non-ASCII', async () => {
    const body = '{"event":"user.updated","data":{"name":"Zoë 日本"}}'
    const ok = await verifyWebhook({
      payload: Buffer.from(body),
      headers: headers({ 'webhook-signature': sign(ID, TS, body) }),
      secret: SECRET,
      now: NOW,
    })
    expect((ok.data as { name: string }).name).toBe('Zoë 日本')
  })

  it('accepts a Headers instance and any header casing', async () => {
    const h = new Headers({ 'Webhook-Id': ID, 'WEBHOOK-TIMESTAMP': TS, 'Webhook-Signature': SIG })
    await expect(
      verifyWebhook({ payload: BODY, headers: h, secret: SECRET, now: NOW }),
    ).resolves.toBeDefined()
    const record = { 'Webhook-Id': ID, 'Webhook-Timestamp': TS, 'WEBHOOK-SIGNATURE': SIG }
    await expect(
      verifyWebhook({ payload: BODY, headers: record, secret: SECRET, now: NOW }),
    ).resolves.toBeDefined()
  })

  it('accepts array header values (Node IncomingHttpHeaders)', async () => {
    await expect(
      verifyWebhook({
        payload: BODY,
        headers: headers({
          'webhook-id': [ID],
          'webhook-signature': ['v1,AAAA', SIG],
        }),
        secret: SECRET,
        now: NOW,
      }),
    ).resolves.toBeDefined()
  })

  it('accepts a list with one valid signature among invalid ones', async () => {
    const list = `v1,bm90LXRoZS1yaWdodC1zaWduYXR1cmUtYXQtYWxsLXh4eHg= ${SIG} v1,Zm9v`
    await expect(
      verifyWebhook({
        payload: BODY,
        headers: headers({ 'webhook-signature': list }),
        secret: SECRET,
        now: NOW,
      }),
    ).resolves.toBeDefined()
  })

  it('accepts signatures joined by a proxy with ", "', async () => {
    await expect(
      verifyWebhook({
        payload: BODY,
        headers: new Headers([
          ['webhook-id', ID],
          ['webhook-timestamp', TS],
          ['webhook-signature', 'v1,Zm9v'],
          ['webhook-signature', SIG],
        ]),
        secret: SECRET,
        now: NOW,
      }),
    ).resolves.toBeDefined()
  })

  it('ignores signatures with other version prefixes', async () => {
    const digest = SIG.slice(3)
    for (const sig of [`v2,${digest}`, `v1a,${digest}`, `V1,${digest}`, digest, `v0,${digest}`]) {
      expect(
        await reason(
          verifyWebhook({
            payload: BODY,
            headers: headers({ 'webhook-signature': sig }),
            secret: SECRET,
            now: NOW,
          }),
        ),
      ).toBe('no_matching_signature')
    }
  })

  it('rejects a tampered body, id or timestamp', async () => {
    const tamperedBody = BODY.replace('true', 'false')
    expect(
      await reason(
        verifyWebhook({ payload: tamperedBody, headers: headers(), secret: SECRET, now: NOW }),
      ),
    ).toBe('no_matching_signature')
    expect(
      await reason(
        verifyWebhook({
          payload: BODY,
          headers: headers({ 'webhook-id': 'evt_02' }),
          secret: SECRET,
          now: NOW,
        }),
      ),
    ).toBe('no_matching_signature')
    expect(
      await reason(
        verifyWebhook({
          payload: BODY,
          headers: headers({ 'webhook-timestamp': '1700000001' }),
          secret: SECRET,
          now: NOW,
        }),
      ),
    ).toBe('no_matching_signature')
  })

  it('rejects the wrong secret and does not base64-decode it', async () => {
    expect(
      await reason(verifyWebhook({ payload: BODY, headers: headers(), secret: 'other', now: NOW })),
    ).toBe('no_matching_signature')
    // A secret is used as UTF-8 bytes even when it looks like base64.
    const b64Secret = 'whsec_dGVzdA=='
    await expect(
      verifyWebhook({
        payload: BODY,
        headers: headers({ 'webhook-signature': sign(ID, TS, BODY, b64Secret) }),
        secret: b64Secret,
        now: NOW,
      }),
    ).resolves.toBeDefined()
  })

  it('rejects a truncated or padded signature', async () => {
    for (const sig of [SIG.slice(0, -1), `${SIG}A`, 'v1,', 'v1']) {
      expect(
        await reason(
          verifyWebhook({
            payload: BODY,
            headers: headers({ 'webhook-signature': sig }),
            secret: SECRET,
            now: NOW,
          }),
        ),
      ).toBe('no_matching_signature')
    }
  })

  it('enforces the timestamp tolerance in both directions', async () => {
    const at = (sec: number) => () => sec * 1000
    const base = { payload: BODY, headers: headers(), secret: SECRET }
    await expect(verifyWebhook({ ...base, now: at(1700000000 + 300) })).resolves.toBeDefined()
    await expect(verifyWebhook({ ...base, now: at(1700000000 - 300) })).resolves.toBeDefined()
    expect(await reason(verifyWebhook({ ...base, now: at(1700000000 + 301) }))).toBe(
      'timestamp_too_old',
    )
    expect(await reason(verifyWebhook({ ...base, now: at(1700000000 - 301) }))).toBe(
      'timestamp_in_future',
    )
    await expect(
      verifyWebhook({ ...base, now: at(1700000000 + 3600), toleranceSeconds: 3600 }),
    ).resolves.toBeDefined()
  })

  it('checks the timestamp against the real clock by default', async () => {
    // The 2023 vector is long past.
    expect(await reason(verifyWebhook({ payload: BODY, headers: headers(), secret: SECRET }))).toBe(
      'timestamp_too_old',
    )
    const ts = String(Math.floor(Date.now() / 1000))
    await expect(
      verifyWebhook({
        payload: BODY,
        headers: headers({ 'webhook-timestamp': ts, 'webhook-signature': sign(ID, ts, BODY) }),
        secret: SECRET,
      }),
    ).resolves.toBeDefined()
  })

  it('rejects a malformed timestamp', async () => {
    for (const ts of ['abc', '1700000000.5', '-1700000000', '1e9', '0x10', '17000000000000000']) {
      expect(
        await reason(
          verifyWebhook({
            payload: BODY,
            headers: headers({ 'webhook-timestamp': ts }),
            secret: SECRET,
            now: NOW,
          }),
        ),
      ).toBe('invalid_timestamp')
    }
  })

  it('reports each missing header', async () => {
    for (const name of ['webhook-id', 'webhook-timestamp', 'webhook-signature']) {
      expect(
        await reason(
          verifyWebhook({
            payload: BODY,
            headers: headers({ [name]: undefined }),
            secret: SECRET,
            now: NOW,
          }),
        ),
      ).toBe('missing_header')
      expect(
        await reason(
          verifyWebhook({
            payload: BODY,
            headers: headers({ [name]: '' }),
            secret: SECRET,
            now: NOW,
          }),
        ),
      ).toBe('missing_header')
    }
    expect(
      await reason(verifyWebhook({ payload: BODY, headers: {}, secret: SECRET, now: NOW })),
    ).toBe('missing_header')
  })

  it('refuses ambiguous repeated id or timestamp headers', async () => {
    expect(
      await reason(
        verifyWebhook({
          payload: BODY,
          headers: headers({ 'webhook-id': [ID, 'evt_other'] }),
          secret: SECRET,
          now: NOW,
        }),
      ),
    ).toBe('missing_header')
  })

  it('does not verify the legacy ssojet-signature header', async () => {
    expect(
      await reason(
        verifyWebhook({
          payload: BODY,
          headers: { 'ssojet-signature': 'sha256=whatever' },
          secret: SECRET,
          now: NOW,
        }),
      ),
    ).toBe('missing_header')
  })

  it('refuses an already-parsed body with an explanation', async () => {
    const e = await verifyWebhook({
      payload: JSON.parse(BODY),
      headers: headers(),
      secret: SECRET,
      now: NOW,
    }).catch((x: unknown) => x)
    expect(e).toBeInstanceOf(WebhookVerificationError)
    expect((e as WebhookVerificationError).reason).toBe('invalid_payload')
    expect((e as Error).message).toMatch(/raw request body/)
  })

  it('rejects a correctly signed body that is not a JSON object', async () => {
    for (const body of ['not json', '[1,2]', 'null', '"x"']) {
      expect(
        await reason(
          verifyWebhook({
            payload: body,
            headers: headers({ 'webhook-signature': sign(ID, TS, body) }),
            secret: SECRET,
            now: NOW,
          }),
        ),
      ).toBe('invalid_payload')
    }
  })

  it('rejects a signed body that is not UTF-8', async () => {
    const body = Buffer.from([0x7b, 0xff, 0x7d])
    expect(
      await reason(
        verifyWebhook({
          payload: body,
          headers: headers({ 'webhook-signature': sign(ID, TS, body) }),
          secret: SECRET,
          now: NOW,
        }),
      ),
    ).toBe('invalid_payload')
  })

  it('requires a secret and a sane tolerance', async () => {
    await expect(verifyWebhook({ payload: BODY, headers: headers(), secret: '' })).rejects.toThrow(
      ConfigError,
    )
    await expect(
      verifyWebhook({ payload: BODY, headers: headers(), secret: SECRET, toleranceSeconds: -1 }),
    ).rejects.toThrow(ConfigError)
    await expect(
      verifyWebhook({
        payload: BODY,
        headers: headers(),
        secret: SECRET,
        toleranceSeconds: Number.NaN,
      }),
    ).rejects.toThrow(ConfigError)
  })
})
