import { ConfigError, WebhookVerificationError } from './errors.js'

/**
 * Verifies SSOJet webhook deliveries signed with the Standard Webhooks
 * scheme (https://www.standardwebhooks.com): the `webhook-id`,
 * `webhook-timestamp` and `webhook-signature` headers.
 *
 * The older `ssojet-signature` header is not checked here.
 *
 * Uses Web Crypto only, so it runs on Node 20+, Workers, Deno and Bun.
 */

/** Default maximum age (and clock skew into the future) of a delivery: 5 minutes. */
export const WEBHOOK_TOLERANCE_SECONDS = 300

export type WebhookHeaders = Headers | Record<string, string | string[] | undefined>

export interface VerifyWebhookParams {
  /**
   * The raw request body, exactly as received: a string, Buffer or
   * Uint8Array. Not a parsed object: re-serializing JSON changes the bytes
   * and the signature will not match.
   */
  payload: string | Uint8Array | ArrayBuffer
  /** The request headers. Lookup is case-insensitive. */
  headers: WebhookHeaders
  /** The endpoint's signing secret, exactly as shown in the SSOJet dashboard. */
  secret: string
  /** Accept deliveries at most this old (or this far in the future). Default 300. */
  toleranceSeconds?: number
  /** Current time in milliseconds since the epoch. Default `Date.now`. For tests. */
  now?: () => number
}

export interface WebhookEvent<T = Record<string, unknown>> {
  event: string
  event_id: string
  data: T
  created_at: string
  [key: string]: unknown
}

const SIGNATURE_VERSION = 'v1'
const TIMESTAMP_PATTERN = /^\d{1,15}$/
const encoder = new TextEncoder()

/**
 * Checks the signature and timestamp of a webhook delivery and returns the
 * parsed event. Throws `WebhookVerificationError` (with a `reason`) when the
 * delivery is not authentic or is too old.
 *
 * A valid delivery can still be a replay within the tolerance window: store
 * the `webhook-id` header of each event you process and skip ids you have
 * already seen. SSOJet retries a failed delivery with the same id.
 */
export async function verifyWebhook<T = Record<string, unknown>>(
  params: VerifyWebhookParams,
): Promise<WebhookEvent<T>> {
  const { payload, headers, secret } = params
  if (typeof secret !== 'string' || secret === '') {
    throw new ConfigError('verifyWebhook: secret is required')
  }
  const tolerance = params.toleranceSeconds ?? WEBHOOK_TOLERANCE_SECONDS
  if (typeof tolerance !== 'number' || !Number.isFinite(tolerance) || tolerance < 0) {
    throw new ConfigError('verifyWebhook: toleranceSeconds must be a non-negative number')
  }
  const body = payloadBytes(payload)

  const msgId = singleHeader(headers, 'webhook-id')
  const timestamp = singleHeader(headers, 'webhook-timestamp')
  const signatureHeader = listHeader(headers, 'webhook-signature')

  if (!TIMESTAMP_PATTERN.test(timestamp)) {
    throw new WebhookVerificationError('invalid_timestamp', 'webhook-timestamp is not a number')
  }
  const nowSec = Math.floor((params.now ?? Date.now)() / 1000)
  const sentAt = Number(timestamp)
  if (nowSec - sentAt > tolerance) {
    throw new WebhookVerificationError('timestamp_too_old', 'Webhook timestamp is too old')
  }
  if (sentAt - nowSec > tolerance) {
    throw new WebhookVerificationError(
      'timestamp_in_future',
      'Webhook timestamp is too far in the future',
    )
  }

  const expected = await sign(secret, msgId, timestamp, body)
  let matched = false
  for (const entry of signatureHeader.split(/\s+/)) {
    const comma = entry.indexOf(',')
    if (comma < 0 || entry.slice(0, comma) !== SIGNATURE_VERSION) continue
    // A trailing comma appears when a proxy joined repeated headers with ", ".
    const candidate = entry.slice(comma + 1).replace(/,+$/, '')
    // Keep comparing after a match so timing does not reveal which entry matched.
    if (constantTimeEqual(candidate, expected)) matched = true
  }
  if (!matched) {
    throw new WebhookVerificationError('no_matching_signature', 'No valid webhook signature found')
  }

  let event: unknown
  try {
    event = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body))
  } catch {
    throw new WebhookVerificationError('invalid_payload', 'Webhook payload is not valid JSON')
  }
  if (!event || typeof event !== 'object' || Array.isArray(event)) {
    throw new WebhookVerificationError('invalid_payload', 'Webhook payload is not a JSON object')
  }
  return event as WebhookEvent<T>
}

async function sign(
  secret: string,
  msgId: string,
  timestamp: string,
  body: Uint8Array,
): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const prefix = encoder.encode(`${msgId}.${timestamp}.`)
  const content = new Uint8Array(prefix.length + body.length)
  content.set(prefix, 0)
  content.set(body, prefix.length)
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, content))
  let binary = ''
  for (const byte of mac) binary += String.fromCharCode(byte)
  return btoa(binary)
}

/** Compares two strings in time that depends only on their lengths. */
function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false
  let diff = 0
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
  return diff === 0
}

function payloadBytes(payload: unknown): Uint8Array {
  if (typeof payload === 'string') return encoder.encode(payload)
  if (payload instanceof Uint8Array) return payload // includes Node's Buffer
  if (payload instanceof ArrayBuffer) return new Uint8Array(payload)
  throw new WebhookVerificationError(
    'invalid_payload',
    'verifyWebhook needs the raw request body (string, Buffer or Uint8Array), not a parsed ' +
      'object. Re-serialized JSON does not match the signed bytes: read the body as text or ' +
      'a raw buffer before any JSON body parser runs.',
  )
}

function rawHeader(headers: WebhookHeaders, name: string): string | string[] | undefined {
  if (!headers || typeof headers !== 'object') return undefined
  if (typeof (headers as Headers).get === 'function') {
    return (headers as Headers).get(name) ?? undefined
  }
  let found: string | string[] | undefined
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== name || value === undefined) continue
    // Two keys differing only in case: treat as repeated values.
    found = found === undefined ? value : [found, value].flat()
  }
  return found
}

function singleHeader(headers: WebhookHeaders, name: string): string {
  const value = rawHeader(headers, name)
  const values = (Array.isArray(value) ? value : [value]).filter(
    (v): v is string => typeof v === 'string' && v.trim() !== '',
  )
  const first = values[0]?.trim()
  if (first === undefined) {
    throw new WebhookVerificationError('missing_header', `Missing ${name} header`)
  }
  // Repeated values are ambiguous: refuse rather than guess which was signed.
  if (values.some((v) => v.trim() !== first)) {
    throw new WebhookVerificationError('missing_header', `${name} header must appear once`)
  }
  return first
}

function listHeader(headers: WebhookHeaders, name: string): string {
  const value = rawHeader(headers, name)
  const joined = (Array.isArray(value) ? value : [value])
    .filter((v): v is string => typeof v === 'string')
    .join(' ')
    .trim()
  if (joined === '') {
    throw new WebhookVerificationError('missing_header', `Missing ${name} header`)
  }
  return joined
}
