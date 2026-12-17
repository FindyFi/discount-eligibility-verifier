import { copyFile, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { generateKeyPair, exportJWK } from 'jose';
import { normalizeConfig } from '../src/server/config.js';
import { privacyPolicyWarnings } from '../src/server/privacy-policy.js';

const publicUrl = 'https://verifier.test';
let dir: string;

beforeAll(async () => {
  dir = await mkdtemp(join(tmpdir(), 'privacy-policy-'));
  await writeFile(join(dir, 'privacy.html'), '<h1>Privacy policy</h1>');
  await copyFile('config/privacy.example.html', join(dir, 'unfinished.html'));
});
afterAll(() => rm(dir, { recursive: true }));

const check = (policyUri?: string, url = publicUrl) => privacyPolicyWarnings({ publicUrl: url, policyUri }, dir);

describe('privacy policy warnings', () => {
  it('accepts a page of this service and a policy hosted elsewhere', async () => {
    expect(await check(`${publicUrl}/privacy.html`)).toEqual([]);
    expect(await check(`${publicUrl}/privacy.html?lang=fi#en`)).toEqual([]);
    expect(await check(`${publicUrl}/app/privacy.html`, `${publicUrl}/app`)).toEqual([]);
    expect(await check('https://operator.test/privacy')).toEqual([]);
  });

  it.each([
    ['nothing configured', undefined, /No policyUri/],
    ['a relative URL', '/privacy.html', /not an https URL/],
    ['plain http', 'http://operator.test/privacy', /not an https URL/],
    ['the old example value', 'https://example.com/privacy', /example address/],
    ['a missing page', `${publicUrl}/missing.html`, /no such page/],
    ['an unfinished template', `${publicUrl}/unfinished.html`, /placeholders/],
    ['a path out of the static files', `${publicUrl}/..%2Fprivacy.html`, /not a page/],
  ])('warns about %s', async (_, uri, message) => {
    const warnings = await check(uri);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(message);
  });

  it('stays quiet on localhost', async () => {
    expect(await check(undefined, 'http://localhost:8374')).toEqual([]);
    expect(await check(undefined, 'http://127.0.0.1:8374')).toEqual([]);
  });
});

describe('policyUri configuration', () => {
  const key = async () => exportJWK((await generateKeyPair('ES256', { extractable: true })).privateKey);
  const load = async (top?: string, fed?: string | false) =>
    normalizeConfig({
      publicUrl,
      policyUri: top,
      trustAnchors: [{ entityId: 'https://ta.test' }],
      credentialTypes: [{ id: 'pension', vct: ['https://pension.test/v1'] }],
      ...(fed === false ? {} : { federation: { policyUri: fed, federationKey: await key(), requestSigningKey: await key() } }),
    });

  it('works without federation', async () => {
    expect((await load('https://a.test/p', false)).policyUri).toBe('https://a.test/p');
  });

  it('applies one value everywhere, wherever it is set', async () => {
    for (const c of [await load('https://a.test/p'), await load(undefined, 'https://a.test/p')]) {
      expect([c.policyUri, c.federation!.policyUri]).toEqual(['https://a.test/p', 'https://a.test/p']);
    }
  });

  it('lets federation.policyUri override the Entity Configuration, and checks both', async () => {
    const c = await load('https://a.test/p', 'https://example.com/privacy');
    expect([c.policyUri, c.federation!.policyUri]).toEqual(['https://a.test/p', 'https://example.com/privacy']);
    expect(await privacyPolicyWarnings(c, dir)).toEqual([expect.stringMatching(/example address/)]);
  });
});
