/**
 * IETF Token Status List (draft-ietf-oauth-status-list): looks up a credential's status in the list it refers to.
 *
 * The Status List Token must be signed with one of the credential issuer's own keys (as the European
 * Disability Card rulebook requires), so a list cannot vouch for credentials of another issuer.
 */
import { inflateRawSync, inflateSync } from 'node:zlib';
import { b64urlDecode, decodeJwtUnverified, fetchText, isHttpsUrl, isObject, TransientError, verifyWithJwks, type Fetcher } from './util.js';

/** 0 valid, 1 invalid (revoked), 2 suspended; other values are application-specific. */
export type StatusValue = number;
export const STATUS_VALID = 0;

export interface StatusListOptions {
  fetch: Fetcher;
  allowedAlgs: string[];
  clockSkewSeconds?: number;
  /** Cache time when the token has no ttl. Default 300 s. */
  defaultTtlSeconds?: number;
  /** Upper bound for caching, whatever the token's ttl says. Default 3600 s. */
  maxTtlSeconds?: number;
}

/** The reference is malformed or the list is not trustworthy: the credential cannot be accepted. */
export class StatusListError extends Error {
  override name = 'StatusListError';
}

interface CachedList {
  bits: number;
  list: Buffer;
  until: number;
}

const TOKEN_TYP = 'statuslist+jwt';

export class StatusListChecker {
  private readonly cache = new Map<string, CachedList>();

  constructor(private readonly opts: StatusListOptions) {}

  /**
   * Returns the status value of `ref` (a credential's `status.status_list`), checking the list's signature
   * against the issuer's keys. Throws StatusListError for invalid references and lists, TransientError
   * when the list cannot be fetched.
   */
  async check(issuer: string, ref: unknown, keySets: { jwks: { keys?: unknown[] } }[], nowS: number): Promise<StatusValue> {
    if (!isObject(ref)) throw new StatusListError('status.status_list is not an object');
    const { idx, uri } = ref;
    if (typeof idx !== 'number' || !Number.isInteger(idx) || idx < 0) throw new StatusListError(`status.status_list.idx ${JSON.stringify(idx)} is not a non-negative integer`);
    if (!isHttpsUrl(uri)) throw new StatusListError(`status.status_list.uri ${JSON.stringify(uri)} is not an https URL`);

    const key = `${issuer} ${uri}`;
    let entry = this.cache.get(key);
    if (!entry || entry.until <= nowS) {
      entry = await this.fetchList(uri, keySets, nowS);
      this.cache.set(key, entry);
    }
    return readStatus(entry.list, entry.bits, idx, uri);
  }

  private async fetchList(uri: string, keySets: { jwks: { keys?: unknown[] } }[], nowS: number): Promise<CachedList> {
    const skew = this.opts.clockSkewSeconds ?? 60;
    const res = await fetchText(this.opts.fetch, uri, { accept: `application/${TOKEN_TYP}` }).catch((e: Error) => {
      throw new TransientError(`Could not fetch the status list: ${e.message}`);
    });
    if (res.status !== 200) throw new TransientError(`Could not fetch the status list: HTTP ${res.status} at ${uri}`);
    const jwt = res.body.trim().replace(/^"|"$/g, '');

    let header;
    try {
      header = decodeJwtUnverified(jwt).header;
    } catch (e) {
      throw new StatusListError(`Status list at ${uri} is not a JWT: ${(e as Error).message}`);
    }
    if (typeof header.typ !== 'string' || header.typ.toLowerCase() !== TOKEN_TYP) throw new StatusListError(`Status list token has typ ${JSON.stringify(header.typ)}, expected "${TOKEN_TYP}"`);

    let payloadBytes: Uint8Array | undefined;
    const errors: string[] = [];
    for (const ks of keySets) {
      try {
        payloadBytes = (await verifyWithJwks(jwt, ks.jwks, this.opts.allowedAlgs)).payload;
        break;
      } catch (e) {
        errors.push((e as Error).message);
      }
    }
    if (!payloadBytes) throw new StatusListError(`Status list token is not signed with the issuer's keys (${errors.join('; ') || 'no keys'})`);
    const payload = JSON.parse(Buffer.from(payloadBytes).toString('utf8')) as Record<string, unknown>;

    if (payload.sub !== uri) throw new StatusListError(`Status list token has sub ${JSON.stringify(payload.sub)}, expected the URI it was fetched from (${uri})`);
    if (typeof payload.exp === 'number' && payload.exp + skew < nowS) throw new StatusListError('Status list token has expired');
    const sl = payload.status_list;
    if (!isObject(sl) || ![1, 2, 4, 8].includes(sl.bits as number) || typeof sl.lst !== 'string') {
      throw new StatusListError('Status list token has no valid status_list (bits 1, 2, 4 or 8 and lst)');
    }
    const list = decompress(sl.lst);

    const ttl = Math.min(typeof payload.ttl === 'number' && payload.ttl > 0 ? payload.ttl : (this.opts.defaultTtlSeconds ?? 300), this.opts.maxTtlSeconds ?? 3600);
    const until = Math.min(nowS + ttl, typeof payload.exp === 'number' ? payload.exp : Infinity);
    return { bits: sl.bits as number, list, until };
  }
}

/** The status list is DEFLATE-compressed in the ZLIB format; raw DEFLATE is accepted too. */
function decompress(lst: string): Buffer {
  const bytes = b64urlDecode(lst);
  try {
    return inflateSync(bytes);
  } catch {
    try {
      return inflateRawSync(bytes);
    } catch (e) {
      throw new StatusListError(`Status list cannot be decompressed: ${(e as Error).message}`);
    }
  }
}

/** Statuses are packed least significant bits first: index 0 is in the lowest bits of byte 0. */
export function readStatus(list: Uint8Array, bits: number, idx: number, uri = 'the status list'): StatusValue {
  const bitPos = idx * bits;
  const byte = list[Math.floor(bitPos / 8)];
  if (byte === undefined) throw new StatusListError(`Status index ${idx} is outside ${uri}`);
  return (byte >> (bitPos % 8)) & ((1 << bits) - 1);
}

export function describeStatus(v: StatusValue): string {
  return v === 1 ? 'revoked' : v === 2 ? 'suspended' : `given status ${v}`;
}
