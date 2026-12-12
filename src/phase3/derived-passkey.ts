// SPDX-License-Identifier: GPL-3.0-only
// Trust-Inherited Derived Passkey ID (WebAuthn FIDO2 + Origin Wallet Assurance) for AX-1C / AX-WebSigner.

import {
  createHash,
  createHmac,
  createPublicKey,
  hkdfSync,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
  verify as cryptoVerify,
  type JsonWebKey,
  type KeyObject,
} from 'node:crypto';
import type { OriginWalletId, Phase3VerificationVerdict, TrustQuality } from './contracts.js';
import { jwkThumbprint } from './sd-jwt.js';

export type PasskeyAlgorithm = 'ES256' | 'EdDSA';

export interface DerivedPasskeyRecord {
  derivedId: string;
  credentialId: string;
  deviceLabel: string;
  publicKeyJwk: JsonWebKey;
  publicKeyThumbprint: string;
  alg: PasskeyAlgorithm;
  signCount: number;
  rpId: string;
  origin: string;
  tenant: string;
  originWallet?: OriginWalletId;
  trustQuality: TrustQuality;
  verifiedPredicates: string[];
  issuerId?: string;
  issuerCountry?: string;
  originSessionId?: string;
  subjectKey: string;
  prfSupported: boolean;
  status: 'active' | 'revoked';
  enrolledAt: string;
  expiresAt: string;
  lastUsedAt?: string;
  revokedAt?: string;
  revokedReason?: string;
}

export interface DerivedPasskeyAttestation {
  version: 1;
  derivedId: string;
  credentialId: string;
  subjectKey: string;
  tenant: string;
  rpId: string;
  trustQuality: TrustQuality;
  originWallet?: OriginWalletId;
  verifiedPredicates: string[];
  issuerId?: string;
  issuerCountry?: string;
  accountAuthorityFingerprint: string;
  issuedAt: string;
  expiresAt: string;
  mac: string;
}

export interface WebAuthnResponsePayload {
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
}

export function derivePairwiseKeyFromPrf(
  prfOutput: Uint8Array | Buffer,
  context: { rpId: string; tenant: string; purpose: string }
): Buffer {
  if (prfOutput.byteLength < 16) throw new Error('WebAuthn PRF output must be at least 16 bytes');
  const salt = createHash('sha256').update(`aesirx-prf-salt|${context.rpId}|${context.tenant}`).digest();
  const info = Buffer.from(`aesirx-derived-key|v1|${context.purpose}`, 'utf8');
  return Buffer.from(hkdfSync('sha256', prfOutput, salt, info, 32));
}

function verifyWebAuthn(params: {
  expectedType: 'webauthn.create' | 'webauthn.get';
  expectedChallenge: string;
  expectedOrigin: string;
  expectedRpId: string;
  publicKeyJwk: JsonWebKey;
  alg: PasskeyAlgorithm;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
}): { ok: boolean; signCount: number; reason?: string } {
  let clientData: { type?: string; challenge?: string; origin?: string };
  try {
    clientData = JSON.parse(Buffer.from(params.clientDataJSON, 'base64url').toString('utf8')) as {
      type?: string;
      challenge?: string;
      origin?: string;
    };
  } catch {
    return { ok: false, signCount: 0, reason: 'malformed_client_data_json' };
  }
  if (clientData.type !== params.expectedType) return { ok: false, signCount: 0, reason: 'webauthn_type_mismatch' };
  if (clientData.challenge !== params.expectedChallenge) return { ok: false, signCount: 0, reason: 'webauthn_challenge_mismatch' };
  if (clientData.origin !== params.expectedOrigin) return { ok: false, signCount: 0, reason: 'webauthn_origin_mismatch' };

  const authRaw = Buffer.from(params.authenticatorData, 'base64url');
  if (authRaw.length < 37) return { ok: false, signCount: 0, reason: 'malformed_authenticator_data' };
  const expectedRpHash = createHash('sha256').update(params.expectedRpId, 'utf8').digest();
  if (!authRaw.subarray(0, 32).equals(expectedRpHash)) return { ok: false, signCount: 0, reason: 'webauthn_rpid_mismatch' };
  const flags = authRaw[32];
  if (!(flags & 0x01) || !(flags & 0x04)) return { ok: false, signCount: 0, reason: 'webauthn_uv_required' };
  const signCount = authRaw.readUInt32BE(33);

  const clientDataHash = createHash('sha256').update(Buffer.from(params.clientDataJSON, 'base64url')).digest();
  const signedBytes = Buffer.concat([authRaw, clientDataHash]);
  const sigBuf = Buffer.from(params.signature, 'base64url');

  let keyObj: KeyObject;
  try {
    keyObj = createPublicKey({ key: params.publicKeyJwk as unknown as Record<string, unknown>, format: 'jwk' });
  } catch {
    return { ok: false, signCount: 0, reason: 'invalid_passkey_public_jwk' };
  }
  const ok =
    params.alg === 'EdDSA'
      ? cryptoVerify(null, signedBytes, keyObj, sigBuf)
      : cryptoVerify('sha256', signedBytes, keyObj, sigBuf) ||
        cryptoVerify('sha256', signedBytes, { key: keyObj, dsaEncoding: 'ieee-p1363' }, sigBuf);
  return ok ? { ok: true, signCount } : { ok: false, signCount: 0, reason: 'invalid_webauthn_signature' };
}

export class DerivedPasskeyRegistry {
  private readonly records = new Map<string, DerivedPasskeyRecord>();
  private readonly enrollChallenges = new Map<
    string,
    {
      challengeId: string;
      challenge: string;
      rpId: string;
      origin: string;
      tenant: string;
      deviceLabel: string;
      expiresAt: string;
      originVerdict?: Phase3VerificationVerdict;
      consumed: boolean;
    }
  >();
  private readonly assertChallenges = new Map<
    string,
    {
      challengeId: string;
      challenge: string;
      rpId: string;
      origin: string;
      tenant: string;
      allowedCredentialIds: string[];
      expiresAt: string;
      consumed: boolean;
    }
  >();
  private readonly consumedOriginSessions = new Set<string>();
  private readonly secret: Buffer;
  private readonly nowMs: () => number;

  constructor(options: { attestationSecret?: string; nowMs?: () => number } = {}) {
    this.secret = options.attestationSecret ? Buffer.from(options.attestationSecret, 'utf8') : randomBytes(32);
    this.nowMs = options.nowMs ?? Date.now;
  }

  private key(tenant: string, credentialId: string): string {
    return `${tenant}:${credentialId}`;
  }

  computeAccountAuthorityFingerprint(subjectKey: string, tenant: string): string {
    const active = [...this.records.values()]
      .filter((r) => r.tenant === tenant && r.subjectKey === subjectKey && r.status === 'active')
      .map((r) => `${r.credentialId}:${r.publicKeyThumbprint}:${r.trustQuality}`)
      .sort();
    return createHash('sha256').update(`aesirx-authority|${tenant}|${subjectKey}|${active.join('|')}`).digest('hex');
  }

  signAttestation(record: DerivedPasskeyRecord): DerivedPasskeyAttestation {
    const body = {
      version: 1 as const,
      derivedId: record.derivedId,
      credentialId: record.credentialId,
      subjectKey: record.subjectKey,
      tenant: record.tenant,
      rpId: record.rpId,
      trustQuality: record.trustQuality,
      ...(record.originWallet ? { originWallet: record.originWallet } : {}),
      verifiedPredicates: [...record.verifiedPredicates].sort(),
      ...(record.issuerId ? { issuerId: record.issuerId } : {}),
      ...(record.issuerCountry ? { issuerCountry: record.issuerCountry } : {}),
      accountAuthorityFingerprint: this.computeAccountAuthorityFingerprint(record.subjectKey, record.tenant),
      issuedAt: new Date(this.nowMs()).toISOString(),
      expiresAt: record.expiresAt,
    };
    const mac = createHmac('sha256', this.secret).update(JSON.stringify(body)).digest('hex');
    return { ...body, mac };
  }

  verifyAttestation(attestation: DerivedPasskeyAttestation): { valid: boolean; reason?: string } {
    const { mac, ...body } = attestation;
    const expected = createHmac('sha256', this.secret).update(JSON.stringify(body)).digest('hex');
    if (mac !== expected) return { valid: false, reason: 'invalid_attestation_mac' };
    if (this.nowMs() > Date.parse(attestation.expiresAt)) return { valid: false, reason: 'attestation_expired' };
    const record = this.records.get(this.key(attestation.tenant, attestation.credentialId));
    if (!record || record.status !== 'active') return { valid: false, reason: 'derived_passkey_revoked_or_missing' };
    if (this.computeAccountAuthorityFingerprint(record.subjectKey, record.tenant) !== attestation.accountAuthorityFingerprint) {
      return { valid: false, reason: 'account_authority_changed' };
    }
    return { valid: true };
  }

  beginEnrollment(params: {
    originVerdict?: Phase3VerificationVerdict;
    origin: string;
    rpId: string;
    tenant: string;
    deviceLabel?: string;
    allowSelfAsserted?: boolean;
  }) {
    const now = this.nowMs();
    if (params.originVerdict) {
      if (params.originVerdict.status !== 'verified') throw new Error('Origin wallet verdict must be verified');
      if (params.originVerdict.tenant !== params.tenant || params.originVerdict.origin !== params.origin) {
        throw new Error('Origin wallet verdict origin or tenant mismatch');
      }
      if (this.consumedOriginSessions.has(params.originVerdict.sessionId)) {
        throw new Error('Origin verification session already consumed');
      }
    } else if (!params.allowSelfAsserted) {
      throw new Error('Verified Origin ID verdict required to enroll a trust-inherited derived passkey');
    }

    const challengeId = randomUUID();
    const challenge = randomBytes(32).toString('base64url');
    const expiresAt = new Date(now + 300_000).toISOString();
    const stored = {
      challengeId,
      challenge,
      rpId: params.rpId,
      origin: params.origin,
      tenant: params.tenant,
      deviceLabel: (params.deviceLabel?.trim() || 'Passkey Device').slice(0, 64),
      expiresAt,
      originVerdict: params.originVerdict,
      consumed: false,
    };
    this.enrollChallenges.set(challengeId, stored);
    return {
      challengeId,
      challenge,
      rpId: stored.rpId,
      origin: stored.origin,
      tenant: stored.tenant,
      deviceLabel: stored.deviceLabel,
      expectedTrustQuality: params.originVerdict ? params.originVerdict.trustQuality : ('self_asserted' as TrustQuality),
      expiresAt,
    };
  }

  completeEnrollment(
    params: WebAuthnResponsePayload & {
      challengeId: string;
      origin: string;
      tenant: string;
      publicKeyJwk: JsonWebKey;
      alg: PasskeyAlgorithm;
      prfSupported?: boolean;
      revokeCredentialIds?: string[];
    }
  ) {
    const stored = this.enrollChallenges.get(params.challengeId);
    if (!stored) throw new Error('Enrollment challenge not found');
    if (stored.consumed) throw new Error('Enrollment challenge already consumed (replay rejected)');
    if (stored.tenant !== params.tenant || stored.origin !== params.origin) {
      throw new Error('Enrollment challenge origin or tenant mismatch');
    }
    const now = this.nowMs();
    if (now > Date.parse(stored.expiresAt)) {
      stored.consumed = true;
      throw new Error('Enrollment challenge expired');
    }
    const sigCheck = verifyWebAuthn({
      expectedType: 'webauthn.create',
      expectedChallenge: stored.challenge,
      expectedOrigin: stored.origin,
      expectedRpId: stored.rpId,
      publicKeyJwk: params.publicKeyJwk,
      alg: params.alg,
      clientDataJSON: params.clientDataJSON,
      authenticatorData: params.authenticatorData,
      signature: params.signature,
    });
    if (!sigCheck.ok) throw new Error(`WebAuthn enrollment failed: ${sigCheck.reason}`);

    stored.consumed = true;
    if (stored.originVerdict) this.consumedOriginSessions.add(stored.originVerdict.sessionId);

    const thumbprint = jwkThumbprint(params.publicKeyJwk);
    const derivedId = `did:key:passkey:${thumbprint}`;
    const subjectKey = stored.originVerdict?.pairwiseSubjectHash ?? derivedId;

    let revokedCount = 0;
    if (params.revokeCredentialIds && params.revokeCredentialIds.length > 0) {
      if (!stored.originVerdict || stored.originVerdict.trustQuality !== 'national_authority') {
        throw new Error('Origin-ID recovery revocation requires national_authority origin verdict');
      }
      for (const oldId of params.revokeCredentialIds) {
        const rec = this.records.get(this.key(params.tenant, oldId));
        if (rec && rec.subjectKey === subjectKey && rec.status === 'active') {
          rec.status = 'revoked';
          rec.revokedAt = new Date(now).toISOString();
          rec.revokedReason = 'origin_id_recovery_replacement';
          revokedCount++;
        }
      }
    }

    const record: DerivedPasskeyRecord = {
      derivedId,
      credentialId: params.credentialId,
      deviceLabel: stored.deviceLabel,
      publicKeyJwk: params.publicKeyJwk,
      publicKeyThumbprint: thumbprint,
      alg: params.alg,
      signCount: sigCheck.signCount,
      rpId: stored.rpId,
      origin: stored.origin,
      tenant: params.tenant,
      ...(stored.originVerdict
        ? {
            originWallet: stored.originVerdict.walletId,
            trustQuality: stored.originVerdict.trustQuality,
            verifiedPredicates: [...stored.originVerdict.verifiedPredicates],
            issuerId: stored.originVerdict.issuerId,
            issuerCountry: stored.originVerdict.issuerCountry,
            originSessionId: stored.originVerdict.sessionId,
          }
        : { trustQuality: 'self_asserted', verifiedPredicates: [] }),
      subjectKey,
      prfSupported: Boolean(params.prfSupported),
      status: 'active',
      enrolledAt: new Date(now).toISOString(),
      expiresAt: new Date(now + 90 * 86_400_000).toISOString(),
    };
    this.records.set(this.key(params.tenant, params.credentialId), record);
    return { record: { ...record }, attestation: this.signAttestation(record), revokedCount };
  }

  beginAssertion(params: { origin: string; rpId: string; tenant: string; credentialId?: string; subjectKey?: string }) {
    const allowedCredentialIds: string[] = [];
    if (params.credentialId) allowedCredentialIds.push(params.credentialId);
    else if (params.subjectKey) {
      for (const r of this.records.values()) {
        if (r.tenant === params.tenant && r.subjectKey === params.subjectKey && r.status === 'active') {
          allowedCredentialIds.push(r.credentialId);
        }
      }
    }
    const challengeId = randomUUID();
    const challenge = randomBytes(32).toString('base64url');
    const expiresAt = new Date(this.nowMs() + 300_000).toISOString();
    this.assertChallenges.set(challengeId, {
      challengeId,
      challenge,
      rpId: params.rpId,
      origin: params.origin,
      tenant: params.tenant,
      allowedCredentialIds,
      expiresAt,
      consumed: false,
    });
    return { challengeId, challenge, rpId: params.rpId, origin: params.origin, tenant: params.tenant, allowedCredentialIds, expiresAt };
  }

  completeAssertion(params: WebAuthnResponsePayload & { challengeId: string; origin: string; tenant: string }) {
    const stored = this.assertChallenges.get(params.challengeId);
    if (!stored) return { verified: false, reason: 'assertion_challenge_not_found' };
    if (stored.consumed) return { verified: false, reason: 'assertion_challenge_replayed' };
    if (stored.tenant !== params.tenant || stored.origin !== params.origin) {
      return { verified: false, reason: 'assertion_origin_or_tenant_mismatch' };
    }
    stored.consumed = true;
    const record = this.records.get(this.key(params.tenant, params.credentialId));
    if (!record) return { verified: false, reason: 'derived_passkey_not_found' };
    if (record.status !== 'active') return { verified: false, reason: 'derived_passkey_revoked' };
    const sigCheck = verifyWebAuthn({
      expectedType: 'webauthn.get',
      expectedChallenge: stored.challenge,
      expectedOrigin: stored.origin,
      expectedRpId: stored.rpId,
      publicKeyJwk: record.publicKeyJwk,
      alg: record.alg,
      clientDataJSON: params.clientDataJSON,
      authenticatorData: params.authenticatorData,
      signature: params.signature,
    });
    if (!sigCheck.ok) return { verified: false, reason: sigCheck.reason };
    if ((record.signCount > 0 || sigCheck.signCount > 0) && sigCheck.signCount <= record.signCount) {
      return { verified: false, reason: 'passkey_sign_count_regression' };
    }
    record.signCount = sigCheck.signCount;
    record.lastUsedAt = new Date(this.nowMs()).toISOString();
    return {
      verified: true,
      record: { ...record },
      accountAuthorityFingerprint: this.computeAccountAuthorityFingerprint(record.subjectKey, record.tenant),
      attestation: this.signAttestation(record),
    };
  }

  listDevices(subjectKey: string, tenant: string) {
    const devices = [...this.records.values()]
      .filter((r) => r.tenant === tenant && r.subjectKey === subjectKey)
      .map((r) => ({ ...r }));
    return {
      subjectKey,
      accountAuthorityFingerprint: this.computeAccountAuthorityFingerprint(subjectKey, tenant),
      devices,
    };
  }

  revokeDevice(params: { credentialId: string; tenant: string; reason?: string }) {
    const rec = this.records.get(this.key(params.tenant, params.credentialId));
    if (!rec) return { revoked: false };
    rec.status = 'revoked';
    rec.revokedAt = new Date(this.nowMs()).toISOString();
    rec.revokedReason = params.reason?.trim() || 'owner_revoked';
    return {
      revoked: true,
      accountAuthorityFingerprint: this.computeAccountAuthorityFingerprint(rec.subjectKey, rec.tenant),
    };
  }
}

export function createTestWebAuthnResponse(params: {
  type: 'webauthn.create' | 'webauthn.get';
  challenge: string;
  origin: string;
  rpId: string;
  credentialId: string;
  privateKey: KeyObject;
  alg: PasskeyAlgorithm;
  signCount?: number;
}): WebAuthnResponsePayload {
  const clientDataJSON = Buffer.from(
    JSON.stringify({ type: params.type, challenge: params.challenge, origin: params.origin, crossOrigin: false }),
    'utf8'
  ).toString('base64url');
  const rpIdHash = createHash('sha256').update(params.rpId, 'utf8').digest();
  const counterBuf = Buffer.alloc(4);
  counterBuf.writeUInt32BE(params.signCount ?? 0, 0);
  const authData = Buffer.concat([rpIdHash, Buffer.from([0x05]), counterBuf]);
  const clientDataHash = createHash('sha256').update(Buffer.from(clientDataJSON, 'base64url')).digest();
  const signedBytes = Buffer.concat([authData, clientDataHash]);
  const sig =
    params.alg === 'EdDSA'
      ? cryptoSign(null, signedBytes, params.privateKey)
      : cryptoSign('sha256', signedBytes, params.privateKey);
  return {
    credentialId: params.credentialId,
    clientDataJSON,
    authenticatorData: authData.toString('base64url'),
    signature: sig.toString('base64url'),
  };
}
