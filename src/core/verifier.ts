/**
 * Verifies an SD-JWT VC presentation end to end and evaluates discount eligibility.
 */
import { DidResolutionError, didDocumentKeys, resolveDidWeb } from './did-web.js';
import { FederationResolver, type TrustAnchorConfig } from './federation.js';
import { resolveIssuerKeys } from './issuer-keys.js';
import { verifyKeyBinding } from './keybinding.js';
import { claimsOfInterest, evaluatePolicy, getClaim, type CredentialTypePolicy, type PolicyOutcome } from './policy.js';
import { parseSdJwt, reconstructClaims, type ParsedSdJwt } from './sdjwt.js';
import { describeStatus, STATUS_VALID, StatusListChecker, StatusListError } from './status-list.js';
import { isHttpsUrl, isObject, TransientError, verifyWithJwks, type Fetcher, type Json } from './util.js';

export interface VerifierConfig {
  trustAnchors: TrustAnchorConfig[];
  credentialTypes: CredentialTypePolicy[];
  /** Time zone for date-only claims such as "2026-12-31". Default Europe/Helsinki. */
  timeZone?: string;
  clockSkewSeconds?: number;
  /** Signature algorithms accepted for credentials and key binding. */
  allowedAlgs?: string[];
  /** Accept signing keys from /.well-known/jwt-vc-issuer of a federation-trusted issuer. Default true. */
  allowJwtVcIssuerMetadata?: boolean;
  /** What to do with a `status` claim that uses a mechanism other than a Token Status List. Default "reject". */
  unsupportedStatus?: 'reject' | 'accept';
  keyBindingMaxAgeSeconds?: number;
  /**
   * did:web issuers trusted directly, without a federation trust chain. Their DID document supplies the signing keys.
   * Trust rests on the operator's list and on TLS for the DID's domain.
   */
  trustedDidIssuers?: TrustedDidIssuer[];
  fetch?: Fetcher;
}

export interface TrustedDidIssuer {
  did: string;
  name?: string;
  organizationName?: string;
}

export interface VerificationExpectations {
  /** Nonce from the presentation request. */
  nonce?: string;
  /** Accepted KB-JWT audiences, e.g. the request's client_id. */
  audience?: string[];
  /** Restrict to these policy ids (e.g. only "student"). Defaults to all configured types. */
  acceptedTypes?: string[];
  /** Set false only for debugging pasted credentials; production verification always requires key binding. */
  requireKeyBinding?: boolean;
  now?: Date;
}

export type CheckId = 'format' | 'credential_type' | 'validity_period' | 'key_binding' | 'issuer_trust' | 'signature' | 'disclosures' | 'status' | 'eligibility';

export interface Check {
  id: CheckId;
  /** true = passed, false = failed, null = not run */
  ok: boolean | null;
  message: string;
}

export interface VerificationResult {
  /** accepted: eligible; rejected: invalid or ineligible; error: could not complete (e.g. network) — retrying may help. */
  outcome: 'accepted' | 'rejected' | 'error';
  credentialType?: string;
  label?: Record<string, string>;
  issuer?: { entityId: string; name?: string; organizationName?: string; logoUri?: string; trustAnchor?: string };
  /** Only the claims the policy is interested in; never the full disclosed set. */
  claims: Json;
  validUntil?: string;
  checks: Check[];
  reasons: string[];
}

const ORDER: CheckId[] = ['format', 'credential_type', 'validity_period', 'key_binding', 'issuer_trust', 'signature', 'disclosures', 'status', 'eligibility'];
const DEFAULT_ALGS = ['ES256', 'ES384', 'ES512', 'EdDSA', 'PS256'];
const SD_JWT_TYPS = ['dc+sd-jwt', 'vc+sd-jwt'];

class CheckFailed extends Error {
  constructor(
    readonly id: CheckId,
    message: string,
    readonly transient = false,
  ) {
    super(message);
  }
}

export class Verifier {
  readonly federation: FederationResolver;
  private readonly algs: string[];
  private readonly statusLists: StatusListChecker;

  constructor(readonly config: VerifierConfig) {
    this.algs = config.allowedAlgs ?? DEFAULT_ALGS;
    // Anchors named by credential types are trusted for those types only (see trustAnchorsFor).
    const anchors = [...config.trustAnchors];
    for (const id of config.credentialTypes.flatMap((p) => p.trustAnchors ?? [])) {
      if (!anchors.some((a) => a.entityId === id)) anchors.push({ entityId: id });
    }
    this.federation = new FederationResolver({
      trustAnchors: anchors,
      fetch: config.fetch,
      clockSkewSeconds: config.clockSkewSeconds,
    });
    this.statusLists = new StatusListChecker({ fetch: config.fetch ?? ((u, i) => fetch(u, i)), allowedAlgs: this.algs, clockSkewSeconds: config.clockSkewSeconds });
  }

  /** The trust anchors whose federation may issue credentials of this type. */
  trustAnchorsFor(policy: CredentialTypePolicy): string[] {
    return policy.trustAnchors ?? this.config.trustAnchors.map((a) => a.entityId);
  }

  async verify(presentation: string, exp: VerificationExpectations = {}): Promise<VerificationResult> {
    const checks = new Map<CheckId, Check>();
    const pass = (id: CheckId, message: string) => checks.set(id, { id, ok: true, message });
    const result: VerificationResult = { outcome: 'rejected', claims: {}, checks: [], reasons: [] };
    const now = exp.now ?? new Date();
    const nowS = Math.floor(now.getTime() / 1000);
    const skew = this.config.clockSkewSeconds ?? 60;
    const tz = this.config.timeZone ?? 'Europe/Helsinki';

    try {
      // 1. Structure
      let parsed: ParsedSdJwt;
      try {
        parsed = parseSdJwt(presentation);
      } catch (e) {
        throw new CheckFailed('format', (e as Error).message);
      }
      const typ = typeof parsed.header.typ === 'string' ? parsed.header.typ.toLowerCase() : undefined;
      if (typ && !SD_JWT_TYPS.includes(typ)) throw new CheckFailed('format', `Unexpected typ "${parsed.header.typ}"`);
      if (typeof parsed.header.alg !== 'string' || !this.algs.includes(parsed.header.alg)) {
        throw new CheckFailed('format', `Signature algorithm "${String(parsed.header.alg)}" is not allowed`);
      }
      pass('format', `SD-JWT VC with ${parsed.disclosures.length} disclosure(s)${parsed.kbJwt ? ' and key binding' : ''}`);
      const payload = parsed.payload;

      // 2. Credential type
      const candidates = exp.acceptedTypes ? this.config.credentialTypes.filter((p) => exp.acceptedTypes!.includes(p.id)) : this.config.credentialTypes;
      // Several types may share a vct with different rules (e.g. a disability card with or without the letter A).
      let matching = candidates.filter((p) => typeof payload.vct === 'string' && p.vct.includes(payload.vct));
      if (matching.length === 0) throw new CheckFailed('credential_type', `Credential type ${JSON.stringify(payload.vct)} is not accepted here`);
      let policy = matching[0]!;
      result.credentialType = policy.id;
      result.label = policy.label;
      pass('credential_type', `${matching.map((p) => p.id).join(' or ')} (${String(payload.vct)})`);

      // 3. Validity period
      if (payload.exp !== undefined) {
        if (typeof payload.exp !== 'number') throw new CheckFailed('validity_period', 'exp is not a number');
        if (payload.exp + skew < nowS) throw new CheckFailed('validity_period', `Credential expired at ${new Date(payload.exp * 1000).toISOString()}`);
      }
      if (typeof payload.nbf === 'number' && payload.nbf - skew > nowS) throw new CheckFailed('validity_period', 'Credential is not yet valid');
      if (typeof payload.iat === 'number' && payload.iat - skew > nowS) throw new CheckFailed('validity_period', 'Credential is issued in the future');
      pass('validity_period', payload.exp !== undefined ? `Valid until ${new Date((payload.exp as number) * 1000).toISOString()}` : 'No expiry set');

      // 4. Key binding
      const sdAlg = typeof payload._sd_alg === 'string' ? payload._sd_alg : 'sha-256';
      if (parsed.kbJwt) {
        if (!exp.nonce || !exp.audience?.length) throw new CheckFailed('key_binding', 'Verifier did not supply nonce and audience to check key binding against');
        try {
          await verifyKeyBinding(parsed.kbJwt, payload.cnf, parsed.presentedSdJwt, sdAlg, {
            nonce: exp.nonce,
            audience: exp.audience,
            allowedAlgs: this.algs,
            clockSkewSeconds: skew,
            maxAgeSeconds: this.config.keyBindingMaxAgeSeconds,
          });
        } catch (e) {
          throw new CheckFailed('key_binding', (e as Error).message);
        }
        pass('key_binding', 'Presented by the credential holder for this request');
      } else if (exp.requireKeyBinding === false) {
        checks.set('key_binding', { id: 'key_binding', ok: null, message: 'Not required (debug mode)' });
      } else {
        throw new CheckFailed('key_binding', 'Presentation has no key binding JWT');
      }

      // 5. Issuer trust
      const iss = payload.iss;
      const trustedDid = typeof iss === 'string' ? this.config.trustedDidIssuers?.find((t) => t.did === iss) : undefined;
      let keySets: { jwks: { keys?: unknown[] }; source: string }[];
      if (trustedDid) {
        let doc;
        try {
          doc = await resolveDidWeb(trustedDid.did, this.config.fetch ?? ((u, i) => fetch(u, i)));
        } catch (e) {
          throw new CheckFailed('issuer_trust', `Trusted issuer ${trustedDid.did} could not be resolved: ${(e as Error).message}`, e instanceof DidResolutionError && e.transient);
        }
        result.issuer = { entityId: trustedDid.did, name: trustedDid.name, organizationName: trustedDid.organizationName, trustAnchor: 'configured trusted issuer' };
        pass('issuer_trust', `${trustedDid.did} is on the configured list of trusted did:web issuers`);
        keySets = [{ jwks: didDocumentKeys(doc), source: 'did:web document' }];
      } else {
        if (!isHttpsUrl(iss)) {
          throw new CheckFailed('issuer_trust', `Issuer ${JSON.stringify(iss)} is not an https entity identifier, so it cannot be checked against the federation${typeof iss === 'string' && iss.startsWith('did:') ? ' and is not a configured trusted did:web issuer' : ''}`);
        }
        const anchors = [...new Set(matching.flatMap((p) => this.trustAnchorsFor(p)))];
        const chain = await this.federation.resolve(iss, anchors);
        if (!chain.ok) {
          // An unreachable issuer that no superior in the federation knows is rejected, not reported as temporary.
          if (chain.transient && (await this.federation.membership(iss, anchors)) === 'not_member') {
            throw new CheckFailed('issuer_trust', `Issuer is not trusted: it is not a member of the federation of ${anchors.join(', ')} (and could not be reached: ${chain.errors.join('; ')})`);
          }
          throw new CheckFailed('issuer_trust', `Issuer is not trusted: ${chain.errors.join('; ')}`, chain.transient);
        }
        matching = matching.filter((p) => this.trustAnchorsFor(p).includes(chain.trustAnchor));
        const fe = isObject(chain.metadata.federation_entity) ? chain.metadata.federation_entity : {};
        result.issuer = {
          entityId: iss,
          name: str(fe.display_name),
          organizationName: str(fe.organization_name),
          logoUri: str(fe.logo_uri),
          trustAnchor: chain.trustAnchor,
        };
        pass('issuer_trust', `Trust chain of ${chain.chain.length} statements to ${chain.trustAnchor}`);
        keySets = await resolveIssuerKeys(chain, { fetch: this.config.fetch, allowJwtVcIssuerMetadata: this.config.allowJwtVcIssuerMetadata ?? true });
      }

      // 6. Signature with trusted keys
      if (keySets.length === 0 || keySets.every((k) => !(k.jwks.keys?.length))) throw new CheckFailed('signature', trustedDid ? 'The issuer\'s DID document lists no assertion keys' : 'Issuer publishes no credential signing keys in its federation metadata');
      const errors: string[] = [];
      let verifiedWith: string | undefined;
      for (const ks of keySets) {
        try {
          await verifyWithJwks(parsed.issuerJwt, ks.jwks, this.algs);
          verifiedWith = ks.source;
          break;
        } catch (e) {
          errors.push(`${ks.source}: ${(e as Error).message}`);
        }
      }
      if (!verifiedWith) throw new CheckFailed('signature', `Signature does not verify with the issuer's keys (${errors.join('; ')})`);
      pass('signature', `Verified with key from ${verifiedWith}`);

      // 7. Disclosures
      let claims: Json;
      try {
        claims = reconstructClaims(parsed).claims;
      } catch (e) {
        throw new CheckFailed('disclosures', (e as Error).message);
      }
      pass('disclosures', `${parsed.disclosures.length} disclosure(s) match the signed digests`);

      // 8. Status
      if (isObject(payload.status) && payload.status.status_list !== undefined) {
        let status: number;
        try {
          status = await this.statusLists.check(String(iss), payload.status.status_list, keySets, nowS);
        } catch (e) {
          if (e instanceof StatusListError || e instanceof TransientError) throw new CheckFailed('status', e.message, e instanceof TransientError);
          throw new CheckFailed('status', `Status list cannot be read: ${(e as Error).message}`);
        }
        if (status !== STATUS_VALID) throw new CheckFailed('status', `Credential has been ${describeStatus(status)} by its issuer`);
        pass('status', 'Not revoked, according to the issuer\'s status list');
      } else if (payload.status !== undefined) {
        if ((this.config.unsupportedStatus ?? 'reject') === 'reject') throw new CheckFailed('status', 'Credential has a status reference of a kind this verifier does not support');
        checks.set('status', { id: 'status', ok: null, message: 'Status reference present but not checked (configured to accept)' });
      } else {
        pass('status', 'Credential is not revocable');
      }

      // 9. Eligibility: the first matching type whose rules the claims meet; otherwise report the first.
      let outcome: PolicyOutcome | undefined;
      for (const p of matching) {
        const o = evaluatePolicy(p, claims, now.getTime(), tz);
        if (!outcome || o.ok) [policy, outcome] = [p, o];
        if (o.ok) break;
      }
      result.credentialType = policy.id;
      result.label = policy.label;
      outcome = outcome!;
      for (const path of claimsOfInterest(policy)) {
        const v = getClaim(claims, path);
        if (v !== undefined) result.claims[path] = v;
      }
      const validUntilMs = Math.min(outcome.validUntil ?? Infinity, typeof payload.exp === 'number' ? payload.exp * 1000 : Infinity);
      if (Number.isFinite(validUntilMs)) result.validUntil = new Date(validUntilMs).toISOString();
      if (!outcome.ok) throw new CheckFailed('eligibility', outcome.failures.join('; '));
      pass('eligibility', `Meets the ${policy.id} policy`);

      result.outcome = 'accepted';
    } catch (e) {
      if (e instanceof CheckFailed) {
        checks.set(e.id, { id: e.id, ok: false, message: e.message });
        result.reasons.push(e.message);
        result.outcome = e.transient ? 'error' : 'rejected';
      } else {
        // Unexpected failures (network errors outside the federation resolver, bugs) never yield "accepted".
        result.reasons.push(`${e instanceof TransientError ? 'Temporary failure' : 'Internal error'}: ${(e as Error).message}`);
        result.outcome = 'error';
      }
    }

    result.checks = ORDER.map((id) => checks.get(id) ?? { id, ok: null, message: 'Not run' });
    return result;
  }
}

function str(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}
