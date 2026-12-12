// SPDX-License-Identifier: GPL-3.0-only
// Phase 3 Multi-Wallet Origin Verifier Manager (AX-1A/B/C).

import { createHash, createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import {
  assertNoPiiInVerdict,
  type OriginWalletId,
  type Phase3PresentationRequest,
  type Phase3VerificationVerdict,
  type WalletCapabilityProfile,
} from './contracts.js';
import {
  verifySdJwtVc,
  type CachedStatusListSnapshot,
  type TrustedSdJwtIssuer,
} from './sd-jwt.js';

export interface OriginAdapterOutcome {
  verified: boolean;
  verifiedPredicates: string[];
  issuerId?: string;
  issuerCountry?: string;
  statusListVersion?: string;
  rawSubjectSeed?: string;
  reason?: string;
}

export interface OriginWalletAdapter {
  profile: WalletCapabilityProfile;
  buildProtocolRequest(req: Omit<Phase3PresentationRequest, 'protocolRequest'>): Record<string, unknown>;
  verify(req: Phase3PresentationRequest, presentation: unknown, nowMs: number): Promise<OriginAdapterOutcome>;
}

const EU_COUNTRIES = new Set([
  'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE',
  'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE', 'EU',
]);

function mapClaimsToPredicates(
  claims: Record<string, unknown>,
  requested: string[],
  allowIdentity: boolean
): string[] {
  const proven = new Set<string>();
  if (claims.age_over_18 === true || claims.age_equal_or_over_18 === true) {
    proven.add('age_over_18');
    proven.add('adult');
  }
  if (claims.age_over_21 === true) {
    proven.add('age_over_21');
    proven.add('age_over_18');
    proven.add('adult');
  }
  const residency = String(claims.resident_country ?? claims.issuing_country ?? claims.nationality ?? '').toUpperCase();
  if (claims.eu_resident === true || EU_COUNTRIES.has(residency)) {
    proven.add('eu_resident');
    proven.add('eu');
  }
  if (allowIdentity) {
    proven.add('pid_verified');
    proven.add('national_authority');
  }
  return requested.length === 0 ? [...proven] : requested.filter((p) => proven.has(p));
}

export function createEudiPidAdapter(config: {
  trustedIssuers: readonly TrustedSdJwtIssuer[];
  resolveStatusList?: (uri: string) => Promise<CachedStatusListSnapshot | undefined> | CachedStatusListSnapshot | undefined;
  enabled?: boolean;
  environment?: WalletCapabilityProfile['environment'];
}): OriginWalletAdapter {
  const enabled = config.enabled ?? config.trustedIssuers.length > 0;
  return {
    profile: {
      id: 'eudi-pid',
      displayName: 'EUDI Wallet (PID)',
      format: 'dc+sd-jwt',
      trustQuality: 'national_authority',
      supportedPredicates: ['pid_verified', 'national_authority', 'age_over_18', 'adult', 'eu_resident', 'eu'],
      enabled,
      ...(enabled ? {} : { gatedReason: 'PHASE3_EUDI_ENABLED is off or no trusted PID issuers are configured' }),
      environment: config.environment ?? 'sandbox',
      protocol: 'openid4vp',
    },
    buildProtocolRequest(req) {
      return {
        protocol: 'openid4vp',
        response_type: 'vp_token',
        nonce: req.nonce,
        aud: req.origin,
        dcql_query: {
          credentials: [
            {
              id: 'eudi_pid',
              format: 'dc+sd-jwt',
              meta: { vct_values: ['urn:eudi:pid:1'] },
              claims: req.requestedPredicates.map((p) => ({ path: [p] })),
            },
          ],
        },
      };
    },
    async verify(req, presentation, nowMs) {
      if (typeof presentation !== 'string') {
        return { verified: false, verifiedPredicates: [], reason: 'expected_compact_sd_jwt' };
      }
      const res = await verifySdJwtVc(presentation, {
        trustedIssuers: config.trustedIssuers,
        expectedAudience: req.origin,
        expectedNonce: req.nonce,
        requireKeyBinding: true,
        resolveStatusList: config.resolveStatusList,
        nowMs,
      });
      if (!res.valid || !res.claims) {
        return { verified: false, verifiedPredicates: [], reason: res.reason ?? 'sd_jwt_invalid' };
      }
      const verifiedPredicates = mapClaimsToPredicates(res.claims, req.requestedPredicates, true);
      if (req.requestedPredicates.length > 0 && verifiedPredicates.length < req.requestedPredicates.length) {
        return { verified: false, verifiedPredicates, reason: 'requested_predicates_not_satisfied' };
      }
      return {
        verified: true,
        verifiedPredicates,
        issuerId: res.issuerId,
        issuerCountry: res.issuerCountry,
        statusListVersion: res.statusListVersion,
        rawSubjectSeed: res.holderJwkThumbprint,
      };
    },
  };
}

export function createEudiAgeAdapter(config: {
  trustedIssuers: readonly TrustedSdJwtIssuer[];
  resolveStatusList?: (uri: string) => Promise<CachedStatusListSnapshot | undefined> | CachedStatusListSnapshot | undefined;
  enabled?: boolean;
  environment?: WalletCapabilityProfile['environment'];
}): OriginWalletAdapter {
  const enabled = config.enabled ?? config.trustedIssuers.length > 0;
  return {
    profile: {
      id: 'eudi-age',
      displayName: 'EU Age Verification Wallet',
      format: 'dc+sd-jwt',
      trustQuality: 'predicate_attested',
      supportedPredicates: ['age_over_18', 'adult', 'age_over_21'],
      enabled,
      ...(enabled ? {} : { gatedReason: 'PHASE3_EUDI_ENABLED is off or no trusted EU age issuers are configured' }),
      environment: config.environment ?? 'sandbox',
      protocol: 'openid4vp',
    },
    buildProtocolRequest(req) {
      return {
        protocol: 'openid4vp',
        response_type: 'vp_token',
        nonce: req.nonce,
        aud: req.origin,
        dcql_query: {
          credentials: [
            {
              id: 'eu_age',
              format: 'dc+sd-jwt',
              meta: { vct_values: ['urn:eu:europa:ec:eudi:age:1'] },
              claims: [{ path: ['age_over_18'] }],
            },
          ],
        },
      };
    },
    async verify(req, presentation, nowMs) {
      if (typeof presentation !== 'string') {
        return { verified: false, verifiedPredicates: [], reason: 'expected_compact_sd_jwt' };
      }
      const res = await verifySdJwtVc(presentation, {
        trustedIssuers: config.trustedIssuers,
        expectedAudience: req.origin,
        expectedNonce: req.nonce,
        requireKeyBinding: true,
        resolveStatusList: config.resolveStatusList,
        nowMs,
      });
      if (!res.valid || !res.claims) {
        return { verified: false, verifiedPredicates: [], reason: res.reason ?? 'sd_jwt_invalid' };
      }
      const verifiedPredicates = mapClaimsToPredicates(res.claims, req.requestedPredicates, false);
      if (req.requestedPredicates.length > 0 && verifiedPredicates.length < req.requestedPredicates.length) {
        return { verified: false, verifiedPredicates, reason: 'requested_predicates_not_satisfied' };
      }
      return {
        verified: true,
        verifiedPredicates,
        issuerId: res.issuerId,
        issuerCountry: res.issuerCountry,
        statusListVersion: res.statusListVersion,
      };
    },
  };
}

export function createConcordiumIdpAdapter(config: {
  verifyPresentation?: (req: Phase3PresentationRequest, presentation: unknown) => Promise<OriginAdapterOutcome>;
  enabled?: boolean;
  environment?: WalletCapabilityProfile['environment'];
}): OriginWalletAdapter {
  const enabled = config.enabled ?? Boolean(config.verifyPresentation);
  return {
    profile: {
      id: 'concordium-idp',
      displayName: 'Concordium ID (Regulated IdP)',
      format: 'concordium-web3id',
      trustQuality: 'national_authority',
      supportedPredicates: ['national_authority', 'age_over_18', 'adult', 'eu_resident', 'eu'],
      enabled,
      ...(enabled ? {} : { gatedReason: 'Concordium Phase 3 facade bridge disabled by configuration' }),
      environment: config.environment ?? 'testnet',
      protocol: 'concordium-web3id',
    },
    buildProtocolRequest(req) {
      return {
        protocol: 'concordium-web3id',
        challenge: req.nonce,
        origin: req.origin,
        predicates: req.requestedPredicates,
      };
    },
    async verify(req, presentation) {
      if (!config.verifyPresentation) {
        return { verified: false, verifiedPredicates: [], reason: 'concordium_verifier_unconfigured' };
      }
      return config.verifyPresentation(req, presentation);
    },
  };
}

export function createMdlWalletAdapter(config: {
  walletId: 'google-mdl' | 'apple-mdl';
  verifyMdl?: (req: Phase3PresentationRequest, presentation: unknown) => Promise<OriginAdapterOutcome>;
  enabled?: boolean;
  environment?: WalletCapabilityProfile['environment'];
}): OriginWalletAdapter {
  const isGoogle = config.walletId === 'google-mdl';
  const enabled = config.enabled ?? Boolean(config.verifyMdl);
  return {
    profile: {
      id: config.walletId,
      displayName: isGoogle ? 'Google Wallet (mDL / ID Pass)' : 'Apple Wallet (mDL / Verify with Wallet)',
      format: isGoogle ? 'mso_mdoc_zk' : 'mso_mdoc',
      trustQuality: 'national_authority',
      supportedPredicates: ['national_authority', 'age_over_18', 'adult', 'eu_resident', 'eu'],
      enabled,
      ...(enabled
        ? {}
        : {
            gatedReason: isGoogle
              ? 'PHASE3_GOOGLE_MDL_ENABLED is off pending relying-party verification approval'
              : 'PHASE3_APPLE_MDL_ENABLED is off pending Apple reader certificate setup',
          }),
      environment: config.environment ?? 'sandbox',
      protocol: isGoogle ? 'openid4vp' : 'digital-credentials-api',
    },
    buildProtocolRequest(req) {
      return {
        protocol: isGoogle ? 'openid4vp' : 'digital-credentials-api',
        format: isGoogle ? 'mso_mdoc_zk' : 'mso_mdoc',
        nonce: req.nonce,
        origin: req.origin,
        docType: 'org.iso.18013.5.1.mDL',
        predicates: req.requestedPredicates,
      };
    },
    async verify(req, presentation) {
      if (!config.verifyMdl) {
        return {
          verified: false,
          verifiedPredicates: [],
          reason: isGoogle ? 'google_mdl_verifier_unconfigured' : 'apple_mdl_verifier_unconfigured',
        };
      }
      return config.verifyMdl(req, presentation);
    },
  };
}

export function signPersonaWebhookPayload(
  rawPayload: string,
  webhookSecret: string,
  timestampSec = Math.floor(Date.now() / 1000)
): string {
  const mac = createHmac('sha256', webhookSecret).update(`${timestampSec}.${rawPayload}`, 'utf8').digest('hex');
  return `t=${timestampSec},v1=${mac}`;
}

function isAtLeastAge(dobIso: string, minAge: number, nowMs: number): boolean {
  const m = dobIso.trim().match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (!m) return false;
  const dobCompact = `${m[1]}${m[2]}${m[3]}`;
  const ref = new Date(nowMs);
  const cutoff = `${ref.getUTCFullYear() - minAge}${String(ref.getUTCMonth() + 1).padStart(2, '0')}${String(ref.getUTCDate()).padStart(2, '0')}`;
  return dobCompact >= '19000101' && dobCompact <= cutoff;
}

export function createPersonaKycAdapter(config: {
  webhookSecret?: string;
  enabled?: boolean;
  maxSkewSeconds?: number;
  environment?: WalletCapabilityProfile['environment'];
}): OriginWalletAdapter {
  const secret = (config.webhookSecret || '').trim();
  const enabled = Boolean(config.enabled && secret);
  const maxSkewSec = config.maxSkewSeconds ?? 300;
  return {
    profile: {
      id: 'persona-kyc',
      displayName: 'Persona KYC (HMAC-Verified Inquiry -> CIS-4 ZKP)',
      format: 'persona-inquiry-v1',
      trustQuality: 'national_authority',
      supportedPredicates: ['kyc_verified', 'national_authority', 'age_over_18', 'adult', 'eu_resident', 'eu'],
      enabled,
      ...(enabled ? {} : { gatedReason: 'PHASE3_PERSONA_ENABLED is off or PHASE3_PERSONA_WEBHOOK_SECRET is unset' }),
      environment: config.environment ?? 'sandbox',
      protocol: 'persona-webhook',
    },
    buildProtocolRequest(req) {
      return {
        protocol: 'persona-webhook',
        format: 'persona-inquiry-v1',
        referenceId: req.nonce,
        origin: req.origin,
        predicates: req.requestedPredicates,
      };
    },
    async verify(req, presentation, nowMs) {
      if (!secret) {
        return { verified: false, verifiedPredicates: [], reason: 'persona_webhook_secret_unconfigured' };
      }
      if (!presentation || typeof presentation !== 'object') {
        return { verified: false, verifiedPredicates: [], reason: 'expected_persona_presentation_object' };
      }
      const p = presentation as { rawPayload?: unknown; personaSignature?: unknown };
      const rawPayload = typeof p.rawPayload === 'string' ? p.rawPayload : '';
      const sigHeader = typeof p.personaSignature === 'string' ? p.personaSignature.trim() : '';
      if (!rawPayload.trim() || !sigHeader) {
        return { verified: false, verifiedPredicates: [], reason: 'missing_persona_payload_or_signature' };
      }

      const parts = new Map<string, string[]>();
      for (const seg of sigHeader.split(',')) {
        const idx = seg.indexOf('=');
        if (idx <= 0) continue;
        const k = seg.slice(0, idx).trim();
        const v = seg.slice(idx + 1).trim();
        if (!parts.has(k)) parts.set(k, []);
        parts.get(k)!.push(v);
      }
      const tSec = Number(parts.get('t')?.[0]);
      const v1Sigs = parts.get('v1') ?? [];
      if (!Number.isInteger(tSec) || v1Sigs.length === 0) {
        return { verified: false, verifiedPredicates: [], reason: 'malformed_persona_signature' };
      }
      if (Math.abs(Math.floor(nowMs / 1000) - tSec) > maxSkewSec) {
        return { verified: false, verifiedPredicates: [], reason: 'persona_signature_expired' };
      }

      const expectedMac = createHmac('sha256', secret).update(`${tSec}.${rawPayload}`, 'utf8').digest();
      let macValid = false;
      for (const hexSig of v1Sigs) {
        if (!/^[0-9a-fA-F]{64}$/.test(hexSig)) continue;
        const cand = Buffer.from(hexSig, 'hex');
        if (cand.length === expectedMac.length && timingSafeEqual(cand, expectedMac)) {
          macValid = true;
          break;
        }
      }
      if (!macValid) {
        return { verified: false, verifiedPredicates: [], reason: 'invalid_persona_signature' };
      }

      let parsed: Record<string, unknown>;
      try {
        parsed = JSON.parse(rawPayload) as Record<string, unknown>;
      } catch {
        return { verified: false, verifiedPredicates: [], reason: 'malformed_persona_json' };
      }
      const rootData = (parsed.data ?? parsed) as Record<string, unknown>;
      const eventAttrs = (rootData.attributes ?? {}) as Record<string, unknown>;
      const nested = (eventAttrs.payload as Record<string, unknown> | undefined)?.data as Record<string, unknown> | undefined;
      const inquiry = nested ?? rootData;
      const inquiryId = String(inquiry.id ?? '').trim();
      const inqAttrs = (inquiry.attributes ?? {}) as Record<string, unknown>;
      const status = String(inqAttrs.status ?? '').trim().toLowerCase();
      if (!inquiryId || (status !== 'approved' && status !== 'completed')) {
        return { verified: false, verifiedPredicates: [], reason: 'persona_inquiry_not_approved' };
      }
      const refId = String(inqAttrs['reference-id'] ?? inqAttrs.referenceId ?? '').trim();
      if (refId && refId !== req.nonce) {
        return { verified: false, verifiedPredicates: [], reason: 'persona_reference_nonce_mismatch' };
      }

      const fields = (inqAttrs.fields ?? {}) as Record<string, { value?: unknown } | unknown>;
      const fieldVal = (k: string): unknown => {
        const entry = fields[k];
        return entry && typeof entry === 'object' && 'value' in (entry as Record<string, unknown>)
          ? (entry as { value?: unknown }).value
          : inqAttrs[k];
      };
      const dob = String(fieldVal('birthdate') ?? '');
      const country = String(fieldVal('address-country-code') ?? fieldVal('nationality') ?? '').trim().toUpperCase();
      const proven = new Set<string>(['kyc_verified', 'national_authority']);
      if (isAtLeastAge(dob, 18, nowMs)) {
        proven.add('age_over_18');
        proven.add('adult');
      }
      if (EU_COUNTRIES.has(country)) {
        proven.add('eu_resident');
        proven.add('eu');
      }
      const verifiedPredicates =
        req.requestedPredicates.length === 0
          ? [...proven]
          : req.requestedPredicates.filter((pred) => proven.has(pred));
      if (req.requestedPredicates.length > 0 && verifiedPredicates.length < req.requestedPredicates.length) {
        return { verified: false, verifiedPredicates, reason: 'requested_predicates_not_satisfied' };
      }
      return {
        verified: true,
        verifiedPredicates,
        issuerId: 'https://withpersona.com',
        issuerCountry: /^[A-Z]{2}$/.test(country) ? country : undefined,
        rawSubjectSeed: `persona:${inquiryId}`,
      };
    },
  };
}

interface StoredSession {
  request: Phase3PresentationRequest;
  consumed: boolean;
  verdict: Phase3VerificationVerdict;
}

export class Phase3PresentationManager {
  private readonly adapters = new Map<OriginWalletId, OriginWalletAdapter>();
  private readonly sessions = new Map<string, StoredSession>();
  private readonly challengeTtlMs: number;
  private readonly verdictTtlMs: number;
  private readonly pairwiseSalt: string;
  private readonly nowMs: () => number;

  constructor(options: {
    adapters: readonly OriginWalletAdapter[];
    challengeTtlMs?: number;
    verdictTtlMs?: number;
    pairwiseSalt?: string;
    nowMs?: () => number;
  }) {
    for (const adapter of options.adapters) this.adapters.set(adapter.profile.id, adapter);
    this.challengeTtlMs = options.challengeTtlMs ?? 300_000;
    this.verdictTtlMs = options.verdictTtlMs ?? 900_000;
    this.pairwiseSalt = options.pairwiseSalt ?? randomBytes(32).toString('hex');
    this.nowMs = options.nowMs ?? Date.now;
  }

  listCapabilities(): WalletCapabilityProfile[] {
    return [...this.adapters.values()].map((a) => ({ ...a.profile }));
  }

  createRequest(params: {
    walletId: OriginWalletId;
    origin: string;
    tenant: string;
    purpose: string;
    policyVersion: string;
    requestedPredicates?: string[];
  }): Phase3PresentationRequest {
    const adapter = this.adapters.get(params.walletId);
    if (!adapter) throw new Error(`Unknown origin wallet "${params.walletId}"`);
    if (!adapter.profile.enabled) {
      throw new Error(adapter.profile.gatedReason ?? `Origin wallet "${params.walletId}" is disabled`);
    }

    const now = this.nowMs();
    const sessionId = randomUUID();
    const nonce = randomBytes(24).toString('base64url');
    const createdAt = new Date(now).toISOString();
    const expiresAt = new Date(now + this.challengeTtlMs).toISOString();
    const requestedPredicates = (params.requestedPredicates ?? []).map((p) => p.trim()).filter(Boolean);

    const base = {
      sessionId,
      walletId: params.walletId,
      origin: params.origin,
      tenant: params.tenant,
      purpose: params.purpose,
      policyVersion: params.policyVersion,
      nonce,
      requestedPredicates,
      createdAt,
      expiresAt,
    };
    const request: Phase3PresentationRequest = {
      ...base,
      protocolRequest: adapter.buildProtocolRequest(base),
    };
    this.sessions.set(sessionId, {
      request,
      consumed: false,
      verdict: {
        sessionId,
        status: 'pending',
        walletId: params.walletId,
        trustQuality: 'self_asserted',
        origin: params.origin,
        tenant: params.tenant,
        purpose: params.purpose,
        policyVersion: params.policyVersion,
        verifiedPredicates: [],
        expiresAt,
      },
    });
    return request;
  }

  async submitPresentation(params: {
    sessionId: string;
    origin: string;
    tenant: string;
    presentation: unknown;
  }): Promise<Phase3VerificationVerdict> {
    const entry = this.sessions.get(params.sessionId);
    if (!entry) throw new Error('Presentation session not found');
    if (entry.request.tenant !== params.tenant) throw new Error('Presentation session tenant mismatch');
    if (entry.request.origin !== params.origin) throw new Error('Presentation session origin mismatch');
    if (entry.consumed) throw new Error('Presentation session already consumed (replay rejected)');

    const now = this.nowMs();
    if (now > Date.parse(entry.request.expiresAt)) {
      entry.consumed = true;
      entry.verdict = { ...entry.verdict, status: 'expired', reason: 'challenge_expired' };
      return entry.verdict;
    }

    entry.consumed = true;
    const adapter = this.adapters.get(entry.request.walletId)!;
    const outcome = await adapter.verify(entry.request, params.presentation, now);
    if (!outcome.verified) {
      entry.verdict = {
        ...entry.verdict,
        status: 'rejected',
        trustQuality: 'self_asserted',
        verifiedPredicates: [],
        reason: outcome.reason ?? 'verification_failed',
      };
      return entry.verdict;
    }

    const pairwiseSubjectHash = outcome.rawSubjectSeed
      ? createHash('sha256')
          .update(`${this.pairwiseSalt}|${entry.request.origin}|${entry.request.tenant}|${outcome.issuerId ?? ''}|${outcome.rawSubjectSeed}`)
          .digest('hex')
      : undefined;

    const verifiedVerdict: Phase3VerificationVerdict = {
      sessionId: entry.request.sessionId,
      status: 'verified',
      walletId: entry.request.walletId,
      trustQuality: adapter.profile.trustQuality,
      origin: entry.request.origin,
      tenant: entry.request.tenant,
      purpose: entry.request.purpose,
      policyVersion: entry.request.policyVersion,
      verifiedPredicates: outcome.verifiedPredicates,
      ...(outcome.issuerId ? { issuerId: outcome.issuerId } : {}),
      ...(outcome.issuerCountry ? { issuerCountry: outcome.issuerCountry } : {}),
      ...(outcome.statusListVersion ? { statusListVersion: outcome.statusListVersion } : {}),
      ...(pairwiseSubjectHash ? { pairwiseSubjectHash } : {}),
      verifiedAt: new Date(now).toISOString(),
      expiresAt: new Date(now + this.verdictTtlMs).toISOString(),
    };
    assertNoPiiInVerdict(verifiedVerdict);
    entry.verdict = verifiedVerdict;
    return verifiedVerdict;
  }

  getVerdict(sessionId: string, tenant: string): Phase3VerificationVerdict | undefined {
    const entry = this.sessions.get(sessionId);
    if (!entry || entry.request.tenant !== tenant) return undefined;
    return { ...entry.verdict };
  }
}
