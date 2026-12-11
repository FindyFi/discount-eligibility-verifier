/** European Disability Card: its own trust anchor, the letter A, and revocation through a Token Status List. */
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { deflateSync } from 'node:zlib';
import { SignJWT, type CryptoKey } from 'jose';
import { beforeEach, describe, expect, it } from 'vitest';
import { Verifier } from '../src/core/verifier.js';
import { readStatus } from '../src/core/status-list.js';
import type { CredentialTypePolicy } from '../src/core/policy.js';
import { normalizeConfig } from '../src/server/config.js';
import { createPresentation } from '../tools/wallet/present.js';
import { newKey, TestFederation } from './helpers/federation.js';
import { issueSdJwt } from './helpers/issuer.js';

const FINDY_TA = 'https://findy.trustregistry.example';
const CARD_TA = 'https://disability-card-issuers.trustregistry.example';
const CARD_ISSUER = 'https://edc.example';
const PENSION_ISSUER = 'https://pension.example';
const CARD_VCT = 'https://disability.digicredential.eu/credentials/0.2.0/EuropeanDisabilityCardVCT.json';
const PENSION_VCT = 'https://alennusperuste.todiste.fi/credentials/v3/PensionCredential';
const STATUS_URI = 'https://edc.example/status/1';
const AUD = 'redirect_uri:https://verifier.example/response';
const NONCE = 'n-0S6_WzA2Mj';
const REVOKED_IDX = 2087;

const card = { vct: [CARD_VCT], trustAnchors: [CARD_TA], validUntilClaim: 'date_of_expiry', disclose: ['issuing_country'] };
const policies: CredentialTypePolicy[] = [
  { id: 'pension', vct: [PENSION_VCT], require: { Voimassa: true } },
  { id: 'disability', ...card },
  { id: 'disability_assistance', ...card, require: { assistance: 'A' } },
];

const holder = await newKey('holder');
const cardKey = await newKey('edc-signing');
const pensionKey = await newKey('pension-signing');
const now = Math.floor(Date.now() / 1000);

let fed: TestFederation;

/** A status list with one bit per credential, where only REVOKED_IDX is set. */
async function publishStatusList(opts: { key?: CryptoKey; kid?: string; sub?: string; typ?: string; bits?: number } = {}) {
  const bits = opts.bits ?? 1;
  const bytes = Buffer.alloc(4096);
  const pos = REVOKED_IDX * bits;
  bytes[Math.floor(pos / 8)] = 1 << pos % 8;
  const jwt = await new SignJWT({ sub: opts.sub ?? STATUS_URI, iat: now, exp: now + 86400, ttl: 3600, status_list: { bits, lst: deflateSync(bytes).toString('base64url') } })
    .setProtectedHeader({ alg: 'ES256', kid: opts.kid ?? 'edc-signing', typ: opts.typ ?? 'statuslist+jwt' })
    .sign(opts.key ?? cardKey.privateKey);
  fed.routes.set(STATUS_URI, { status: 200, body: jwt, contentType: 'application/statuslist+jwt' });
}

beforeEach(async () => {
  fed = new TestFederation();
  await fed.addEntity(FINDY_TA);
  await fed.addEntity(CARD_TA);
  await fed.addEntity(CARD_ISSUER, { authorityHints: [CARD_TA], metadata: { openid_credential_issuer: { jwks: { keys: [cardKey.jwk] } } } });
  await fed.addEntity(PENSION_ISSUER, { authorityHints: [FINDY_TA], metadata: { openid_credential_issuer: { jwks: { keys: [pensionKey.jwk] } } } });
  fed.addSubordinate(CARD_TA, CARD_ISSUER);
  fed.addSubordinate(FINDY_TA, PENSION_ISSUER);
  await publishStatusList();
});

const issueCard = (o: { iss?: string; key?: CryptoKey; kid?: string; idx?: number; assistance?: boolean; claims?: Record<string, unknown> } = {}) =>
  issueSdJwt({
    key: o.key ?? cardKey.privateKey,
    kid: o.kid ?? 'edc-signing',
    claims: {
      iss: o.iss ?? CARD_ISSUER, vct: CARD_VCT, iat: now, exp: now + 86400 * 365,
      status: { status_list: { idx: o.idx ?? 42, uri: STATUS_URI } },
      date_of_issuance: '2026-11-16', date_of_expiry: '2099-11-15', issuing_country: 'FI',
      ...o.claims,
    },
    sdClaims: { given_name: 'Alexandra', family_name: 'Example', document_number: 'EDC0042117', ...(o.assistance === false ? {} : { assistance: 'A' }) },
    holderJwk: holder.jwk,
  });

const present = (sdJwt: string, disclose: string[] = []) => createPresentation(sdJwt, { disclose, holderKey: holder.privateKey, nonce: NONCE, aud: AUD });

const verifier = (credentialTypes = policies) => new Verifier({ trustAnchors: [{ entityId: FINDY_TA }], credentialTypes, fetch: fed.fetch });
const verify = (vp: string, acceptedTypes?: string[], v = verifier()) => v.verify(vp, { nonce: NONCE, audience: [AUD], acceptedTypes });
const failed = (r: { checks: { id: string; ok: boolean | null }[] }) => r.checks.find((c) => c.ok === false)?.id;

describe('European Disability Card', () => {
  it('accepts a valid card through its own trust anchor, disclosing no name', async () => {
    const r = await verify(await present(await issueCard()), ['disability']);
    expect(r.reasons).toEqual([]);
    expect(r.outcome).toBe('accepted');
    expect(r.credentialType).toBe('disability');
    expect(r.issuer?.trustAnchor).toBe(CARD_TA);
    expect(r.claims).toEqual({ date_of_expiry: '2099-11-15', issuing_country: 'FI' });
    expect(r.checks.find((c) => c.id === 'status')).toMatchObject({ ok: true });
  });

  it('requires the letter A only for disability_assistance', async () => {
    const withA = await issueCard();
    expect((await verify(await present(withA, ['assistance']), ['disability_assistance'])).outcome).toBe('accepted');

    const withheld = await verify(await present(withA), ['disability_assistance']);
    expect([withheld.outcome, failed(withheld)]).toEqual(['rejected', 'eligibility']);
    expect(withheld.reasons.join()).toMatch(/assistance.*not disclosed/);

    const withoutA = await issueCard({ assistance: false });
    expect((await verify(await present(withoutA), ['disability_assistance'])).outcome).toBe('rejected');
    expect((await verify(await present(withoutA), ['disability'])).outcome).toBe('accepted');
  });

  it('picks the type whose rules the card meets when a session accepts both', async () => {
    const withoutA = await present(await issueCard({ assistance: false }));
    const order = [policies[0]!, policies[2]!, policies[1]!];
    const r = await verify(withoutA, ['disability_assistance', 'disability'], verifier(order));
    expect([r.outcome, r.credentialType]).toEqual(['accepted', 'disability']);
    const withA = await verify(await present(await issueCard(), ['assistance']), undefined, verifier(order));
    expect([withA.outcome, withA.credentialType, withA.claims.assistance]).toEqual(['accepted', 'disability_assistance', 'A']);
  });

  it('rejects an expired card', async () => {
    const r = await verify(await present(await issueCard({ claims: { date_of_expiry: '2020-01-31' } })));
    expect([r.outcome, failed(r)]).toEqual(['rejected', 'eligibility']);
  });
});

describe('trust anchors per credential type', () => {
  it('does not accept a disability card from an issuer of the general federation', async () => {
    const r = await verify(await present(await issueCard({ iss: PENSION_ISSUER, key: pensionKey.privateKey, kid: 'pension-signing' })));
    expect([r.outcome, failed(r)]).toEqual(['rejected', 'issuer_trust']);
  });

  it('does not accept a pension credential from a card issuer', async () => {
    const sd = await issueSdJwt({ key: cardKey.privateKey, kid: 'edc-signing', claims: { iss: CARD_ISSUER, vct: PENSION_VCT }, sdClaims: { Voimassa: true }, holderJwk: holder.jwk });
    const r = await verify(await present(sd, ['Voimassa']));
    expect([r.outcome, failed(r)]).toEqual(['rejected', 'issuer_trust']);
  });

  it('only follows the anchors of the type when an issuer is in both federations', async () => {
    await fed.addEntity(CARD_ISSUER, { authorityHints: [FINDY_TA, CARD_TA], metadata: { openid_credential_issuer: { jwks: { keys: [cardKey.jwk] } } } });
    fed.addSubordinate(FINDY_TA, CARD_ISSUER);
    const v = verifier();
    const r = await verify(await present(await issueCard()), undefined, v);
    expect([r.outcome, r.issuer?.trustAnchor]).toEqual(['accepted', CARD_TA]);
    const sd = await issueSdJwt({ key: cardKey.privateKey, kid: 'edc-signing', claims: { iss: CARD_ISSUER, vct: PENSION_VCT }, sdClaims: { Voimassa: true }, holderJwk: holder.jwk });
    const p = await verify(await present(sd, ['Voimassa']), undefined, v);
    expect([p.outcome, p.issuer?.trustAnchor]).toEqual(['accepted', FINDY_TA]);
  });
});

describe('Token Status List', () => {
  it('rejects a revoked card', async () => {
    const r = await verify(await present(await issueCard({ idx: REVOKED_IDX })));
    expect([r.outcome, failed(r)]).toEqual(['rejected', 'status']);
    expect(r.reasons.join()).toMatch(/revoked/);
  });

  it('reads multi-bit statuses', async () => {
    await publishStatusList({ bits: 2 });
    expect((await verify(await present(await issueCard({ idx: REVOKED_IDX - 1 })))).outcome).toBe('accepted');
    expect((await verify(await present(await issueCard({ idx: REVOKED_IDX })))).outcome).toBe('rejected');
    expect(readStatus(Uint8Array.from([0b10_01_00_11]), 2, 3)).toBe(2);
    expect(readStatus(Uint8Array.from([0b10_01_00_11]), 2, 2)).toBe(1);
  });

  it('rejects a status list not signed by the issuer', async () => {
    const other = await newKey('edc-signing');
    await publishStatusList({ key: other.privateKey });
    const r = await verify(await present(await issueCard()));
    expect([r.outcome, failed(r)]).toEqual(['rejected', 'status']);
  });

  it('rejects a status list for another URI or of the wrong type', async () => {
    await publishStatusList({ sub: 'https://edc.example/status/2' });
    expect(failed(await verify(await present(await issueCard())))).toBe('status');
    await publishStatusList({ typ: 'JWT' });
    expect(failed(await verify(await present(await issueCard())))).toBe('status');
  });

  it('rejects an index outside the list', async () => {
    const r = await verify(await present(await issueCard({ idx: 10_000_000 })));
    expect([r.outcome, failed(r)]).toEqual(['rejected', 'status']);
  });

  it('reports an unreachable status list as a retryable error', async () => {
    fed.routes.set(STATUS_URI, { status: 503, body: 'down' });
    const r = await verify(await present(await issueCard()));
    expect([r.outcome, failed(r)]).toEqual(['error', 'status']);
  });

  it('caches the list until its ttl', async () => {
    const v = verifier();
    await verify(await present(await issueCard()), undefined, v);
    await verify(await present(await issueCard()), undefined, v);
    expect(fed.requests.filter((u) => u === STATUS_URI)).toHaveLength(1);
  });

  it('rejects status mechanisms other than a status list', async () => {
    const r = await verify(await present(await issueCard({ claims: { status: { status_assertion: {} } } })));
    expect(failed(r)).toBe('status');
  });
});

describe('shipped configuration', () => {
  it('loads the example configuration and credential types', async () => {
    const dir = join(import.meta.dirname, '..', 'config');
    const { parse } = await import('yaml');
    const { interpolateEnv } = await import('../src/server/config.js');
    const raw = parse(interpolateEnv(await readFile(join(dir, 'verifier.example.yaml'), 'utf8'), 'example', {}));
    const c = await normalizeConfig(raw, dir);
    expect(c.kiosk.acceptedTypes).toContain('disability');
    const ids = c.credentialTypes.map((t) => t.id);
    expect(ids).toEqual(['pension', 'student', 'disability', 'disability_assistance']);
    expect(c.credentialTypes.find((t) => t.id === 'student')!.vct).toContain('https://openbadge.digicredential.eu/credentials/student-status/3.1.0/StudentStatusVCT.json');
  });

  it('rejects unknown kiosk types and malformed trust anchors', async () => {
    const base = { publicUrl: 'https://verifier.example', trustAnchors: [{ entityId: FINDY_TA }] };
    await expect(normalizeConfig({ ...base, credentialTypes: policies, kiosk: { acceptedTypes: ['disabled'] } })).rejects.toThrow(/kiosk.acceptedTypes.*disabled/);
    await expect(normalizeConfig({ ...base, credentialTypes: [{ id: 'x', vct: ['v'], trustAnchors: 'https://ta' }] })).rejects.toThrow(/trustAnchors/);
  });
});
