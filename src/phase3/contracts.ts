// SPDX-License-Identifier: GPL-3.0-only
// Phase 3 (AX-1A/B/C) Origin Wallet & Trust-Quality contracts for AesirX Verifier Facade.

export type TrustQuality = 'national_authority' | 'predicate_attested' | 'self_asserted';

export const TRUST_QUALITY_RANK: Readonly<Record<TrustQuality, number>> = {
  self_asserted: 0,
  predicate_attested: 1,
  national_authority: 2,
};

export function meetsTrustQuality(actual: TrustQuality, required: TrustQuality): boolean {
  return TRUST_QUALITY_RANK[actual] >= TRUST_QUALITY_RANK[required];
}

export type OriginWalletId =
  | 'concordium-idp'
  | 'eudi-pid'
  | 'eudi-age'
  | 'google-mdl'
  | 'apple-mdl'
  | 'persona-kyc';

export type WalletProofFormat =
  | 'concordium-web3id'
  | 'dc+sd-jwt'
  | 'mso_mdoc'
  | 'mso_mdoc_zk'
  | 'persona-inquiry-v1';

export type VerificationEnvironment = 'production' | 'testnet' | 'sandbox' | 'fixture';

export interface WalletCapabilityProfile {
  id: OriginWalletId;
  displayName: string;
  format: WalletProofFormat;
  trustQuality: TrustQuality;
  supportedPredicates: string[];
  enabled: boolean;
  gatedReason?: string;
  environment: VerificationEnvironment;
  protocol: 'openid4vp' | 'concordium-web3id' | 'digital-credentials-api' | 'persona-webhook';
}

export interface Phase3PresentationRequest {
  sessionId: string;
  walletId: OriginWalletId;
  origin: string;
  tenant: string;
  purpose: string;
  policyVersion: string;
  nonce: string;
  requestedPredicates: string[];
  protocolRequest: Record<string, unknown>;
  createdAt: string;
  expiresAt: string;
}

export type VerdictStatus = 'pending' | 'verified' | 'rejected' | 'expired';

/**
 * Redacted, zero-PII verification verdict emitted by the Phase 3 verifier facade.
 * Raw government IDs, dates of birth, names, and full wallet presentations are
 * never retained here.
 */
export interface Phase3VerificationVerdict {
  sessionId: string;
  status: VerdictStatus;
  walletId: OriginWalletId;
  trustQuality: TrustQuality;
  origin: string;
  tenant: string;
  purpose: string;
  policyVersion: string;
  verifiedPredicates: string[];
  issuerId?: string;
  issuerCountry?: string;
  statusListVersion?: string;
  pairwiseSubjectHash?: string;
  verifiedAt?: string;
  expiresAt: string;
  reason?: string;
}

export const CONCORDIUM_MAINNET_GENESIS_PREFIX = '9dd9ca4d19e9393877d2c44b70f89acb';
export const CONCORDIUM_TESTNET_GENESIS_PREFIX = '4221332d34e1694168c2a0c0b3fd0f27';

export interface ValidatedNetworkRef {
  canonicalCaip2: string;
  namedNetwork?: 'mainnet' | 'testnet';
  genesisPrefix: string;
  isCustomLocalStack: boolean;
}

export function validateGenesisNetworkRef(
  input: string,
  expectedGenesisHash?: string
): ValidatedNetworkRef {
  const raw = input.trim();
  if (!raw) throw new Error('Network reference is required');

  let ref: ValidatedNetworkRef;
  if (raw === 'mainnet' || raw === `ccd:${CONCORDIUM_MAINNET_GENESIS_PREFIX}`) {
    ref = {
      canonicalCaip2: `ccd:${CONCORDIUM_MAINNET_GENESIS_PREFIX}`,
      namedNetwork: 'mainnet',
      genesisPrefix: CONCORDIUM_MAINNET_GENESIS_PREFIX,
      isCustomLocalStack: false,
    };
  } else if (raw === 'testnet' || raw === `ccd:${CONCORDIUM_TESTNET_GENESIS_PREFIX}`) {
    ref = {
      canonicalCaip2: `ccd:${CONCORDIUM_TESTNET_GENESIS_PREFIX}`,
      namedNetwork: 'testnet',
      genesisPrefix: CONCORDIUM_TESTNET_GENESIS_PREFIX,
      isCustomLocalStack: false,
    };
  } else {
    const caipMatch = raw.match(/^ccd:([0-9a-f]{32})$/i);
    const fullHexMatch = raw.match(/^([0-9a-f]{64})$/i);
    if (!caipMatch && !fullHexMatch) {
      throw new Error(`Malformed Concordium network reference "${raw}"`);
    }
    const prefix = (caipMatch ? caipMatch[1] : fullHexMatch![1].slice(0, 32)).toLowerCase();
    const namedNetwork =
      prefix === CONCORDIUM_MAINNET_GENESIS_PREFIX
        ? 'mainnet'
        : prefix === CONCORDIUM_TESTNET_GENESIS_PREFIX
          ? 'testnet'
          : undefined;
    ref = {
      canonicalCaip2: `ccd:${prefix}`,
      ...(namedNetwork ? { namedNetwork } : {}),
      genesisPrefix: prefix,
      isCustomLocalStack: !namedNetwork,
    };
  }

  if (expectedGenesisHash) {
    const normalizedExpected = expectedGenesisHash.trim().toLowerCase();
    if (!/^[0-9a-f]{32,64}$/.test(normalizedExpected)) {
      throw new Error('Malformed expected genesis hash');
    }
    if (!normalizedExpected.startsWith(ref.genesisPrefix)) {
      throw new Error(
        `Network reference ${ref.canonicalCaip2} does not match expected genesis prefix ${normalizedExpected.slice(0, 32)}`
      );
    }
  }

  return ref;
}

const FORBIDDEN_PII_KEYS = new Set([
  'birth_date',
  'birthdate',
  'dob',
  'given_name',
  'family_name',
  'document_number',
  'personal_administrative_number',
  'portrait',
  'street_address',
  'raw_presentation',
]);

export function assertNoPiiInVerdict(verdict: unknown): void {
  const seen = new Set<unknown>();
  const walk = (node: unknown): void => {
    if (!node || typeof node !== 'object' || seen.has(node)) return;
    seen.add(node);
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (FORBIDDEN_PII_KEYS.has(key.toLowerCase())) {
        throw new Error(`Forbidden PII field "${key}" detected in redacted verdict`);
      }
      walk(value);
    }
  };
  walk(verdict);
}

export interface ConcordiumCis4ZkpRequest {
  challenge: string;
  credentialStatements: Array<{
    id: string;
    type: string[];
    statement: Array<
      | { type: 'AttributeInRange'; attributeTag: 'dob'; lower: string; upper: string }
      | { type: 'AttributeInSet'; attributeTag: 'countryOfResidence' | 'nationality'; set: string[] }
    >;
  }>;
}

export function buildConcordiumCis4Web3IdProofRequest(options: {
  network: 'mainnet' | 'testnet';
  issuerContractIndex: number;
  issuerContractSubindex?: number;
  challenge: string;
  minAge?: number;
  allowedCountries?: readonly string[];
  referenceDate?: Date;
}): ConcordiumCis4ZkpRequest {
  const statements: ConcordiumCis4ZkpRequest['credentialStatements'][number]['statement'] = [];
  const ref = options.referenceDate ?? new Date();
  if (typeof options.minAge === 'number' && Number.isInteger(options.minAge) && options.minAge > 0) {
    const cutoffYear = ref.getUTCFullYear() - options.minAge;
    const mm = String(ref.getUTCMonth() + 1).padStart(2, '0');
    const dd = String(ref.getUTCDate()).padStart(2, '0');
    statements.push({
      type: 'AttributeInRange',
      attributeTag: 'dob',
      lower: '19000101',
      upper: `${cutoffYear}${mm}${dd}`,
    });
  }
  if (options.allowedCountries && options.allowedCountries.length > 0) {
    statements.push({
      type: 'AttributeInSet',
      attributeTag: 'countryOfResidence',
      set: [...new Set(options.allowedCountries.map((c) => c.trim().toUpperCase()).filter(Boolean))].sort(),
    });
  }
  return {
    challenge: options.challenge,
    credentialStatements: [
      {
        id: `did:ccd:${options.network}:sci:${options.issuerContractIndex}:${options.issuerContractSubindex ?? 0}`,
        type: ['VerifiableCredential', 'ConcordiumVerifiableCredential'],
        statement: statements,
      },
    ],
  };
}
