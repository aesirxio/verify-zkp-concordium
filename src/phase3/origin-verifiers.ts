// SPDX-License-Identifier: GPL-3.0-only
// Phase 3 Multi-Wallet Origin Verifier Manager (AX-1A/B/C).

import { createHash, randomBytes, randomUUID } from 'node:crypto';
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
