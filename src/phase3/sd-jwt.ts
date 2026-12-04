// SPDX-License-Identifier: GPL-3.0-only
// Zero-dependency RFC 9901 SD-JWT VC (`dc+sd-jwt`) verifier for EUDI PID & EU Age profiles.

import {
  createHash,
  createPublicKey,
  sign as cryptoSign,
  verify as cryptoVerify,
  type JsonWebKey,
  type KeyObject,
} from 'node:crypto';

export interface TrustedSdJwtIssuer {
  issuerId: string;
  country?: string;
  publicKeys: JsonWebKey[];
  allowedVcts?: string[];
}

export interface CachedStatusListSnapshot {
  uri: string;
  version: string;
  fetchedAtMs: number;
  maxAgeMs: number;
  revokedIndices: ReadonlySet<number>;
}

export interface VerifySdJwtOptions {
  trustedIssuers: readonly TrustedSdJwtIssuer[];
  expectedAudience: string;
  expectedNonce: string;
  requireKeyBinding?: boolean;
  resolveStatusList?: (
    uri: string
  ) => Promise<CachedStatusListSnapshot | undefined> | CachedStatusListSnapshot | undefined;
  nowMs?: number;
}

export interface VerifiedSdJwtResult {
  valid: boolean;
  reason?: string;
  issuerId?: string;
  issuerCountry?: string;
  vct?: string;
  statusListVersion?: string;
  holderJwkThumbprint?: string;
  claims?: Record<string, unknown>;
}

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64url');
}

function base64UrlDecode(input: string): Buffer {
  return Buffer.from(input, 'base64url');
}

function sha256Base64Url(input: string): string {
  return createHash('sha256').update(input, 'ascii').digest('base64url');
}

export function jwkThumbprint(jwk: JsonWebKey): string {
  let canonical: Record<string, unknown>;
  if (jwk.kty === 'OKP') {
    canonical = { crv: jwk.crv, kty: jwk.kty, x: jwk.x };
  } else if (jwk.kty === 'EC') {
    canonical = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
  } else {
    throw new Error(`Unsupported JWK kty "${String(jwk.kty)}"`);
  }
  return createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('base64url');
}

function verifyJwsWithJwk(
  compactJwt: string,
  jwk: JsonWebKey
): { header: Record<string, unknown>; payload: Record<string, unknown> } | null {
  const parts = compactJwt.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, sigB64] = parts;
  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(base64UrlDecode(headerB64).toString('utf8')) as Record<string, unknown>;
    payload = JSON.parse(base64UrlDecode(payloadB64).toString('utf8')) as Record<string, unknown>;
  } catch {
    return null;
  }

  const alg = header.alg;
  const signingInput = Buffer.from(`${headerB64}.${payloadB64}`, 'ascii');
  const signature = base64UrlDecode(sigB64);

  let keyObj: KeyObject;
  try {
    keyObj = createPublicKey({ key: jwk as unknown as Record<string, unknown>, format: 'jwk' });
  } catch {
    return null;
  }

  let ok = false;
  if (alg === 'EdDSA') {
    ok = cryptoVerify(null, signingInput, keyObj, signature);
  } else if (alg === 'ES256') {
    ok = cryptoVerify('sha256', signingInput, { key: keyObj, dsaEncoding: 'ieee-p1363' }, signature);
  } else {
    return null;
  }
  return ok ? { header, payload } : null;
}

export async function verifySdJwtVc(
  compactPresentation: string,
  options: VerifySdJwtOptions
): Promise<VerifiedSdJwtResult> {
  const nowMs = options.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const requireKb = options.requireKeyBinding ?? true;

  if (!compactPresentation || typeof compactPresentation !== 'string' || compactPresentation.length > 65_536) {
    return { valid: false, reason: 'malformed_sd_jwt' };
  }

  const segments = compactPresentation.split('~');
  if (segments.length < 2) return { valid: false, reason: 'malformed_sd_jwt_missing_tilde' };

  const issuerJwt = segments[0];
  const kbJwt = segments[segments.length - 1];
  const disclosures = segments.slice(1, -1).filter((d) => d.length > 0);

  const jwtParts = issuerJwt.split('.');
  if (jwtParts.length !== 3) return { valid: false, reason: 'malformed_issuer_jwt' };

  let unverifiedPayload: Record<string, unknown>;
  try {
    unverifiedPayload = JSON.parse(base64UrlDecode(jwtParts[1]).toString('utf8')) as Record<string, unknown>;
  } catch {
    return { valid: false, reason: 'malformed_issuer_jwt_payload' };
  }

  const iss = typeof unverifiedPayload.iss === 'string' ? unverifiedPayload.iss : '';
  const issuerEntry = options.trustedIssuers.find((i) => i.issuerId === iss);
  if (!issuerEntry) return { valid: false, reason: 'untrusted_issuer' };

  let verifiedIssuer: { header: Record<string, unknown>; payload: Record<string, unknown> } | null = null;
  for (const pubKey of issuerEntry.publicKeys) {
    verifiedIssuer = verifyJwsWithJwk(issuerJwt, pubKey);
    if (verifiedIssuer) break;
  }
  if (!verifiedIssuer) return { valid: false, reason: 'invalid_issuer_signature' };

  const payload = verifiedIssuer.payload;
  const vct = typeof payload.vct === 'string' ? payload.vct : undefined;
  if (issuerEntry.allowedVcts && issuerEntry.allowedVcts.length > 0) {
    if (!vct || !issuerEntry.allowedVcts.includes(vct)) {
      return { valid: false, reason: 'disallowed_credential_vct' };
    }
  }

  const sdAlg = typeof payload._sd_alg === 'string' ? payload._sd_alg : 'sha-256';
  if (sdAlg.toLowerCase() !== 'sha-256') return { valid: false, reason: 'unsupported_sd_alg' };
  if (typeof payload.exp === 'number' && payload.exp <= nowSec) return { valid: false, reason: 'credential_expired' };
  if (typeof payload.nbf === 'number' && payload.nbf > nowSec + 30) return { valid: false, reason: 'credential_not_yet_valid' };

  let statusListVersion: string | undefined;
  const statusObj = payload.status as { status_list?: { uri?: string; idx?: number } } | undefined;
  if (statusObj?.status_list?.uri && typeof statusObj.status_list.idx === 'number') {
    if (!options.resolveStatusList) return { valid: false, reason: 'status_list_resolver_unconfigured' };
    const snapshot = await options.resolveStatusList(statusObj.status_list.uri);
    if (!snapshot) return { valid: false, reason: 'status_list_unavailable' };
    if (nowMs - snapshot.fetchedAtMs > snapshot.maxAgeMs) return { valid: false, reason: 'status_list_stale' };
    if (snapshot.revokedIndices.has(statusObj.status_list.idx)) return { valid: false, reason: 'credential_revoked' };
    statusListVersion = snapshot.version;
  }

  const sdDigests = new Set<string>(
    Array.isArray(payload._sd) ? payload._sd.filter((d): d is string => typeof d === 'string') : []
  );
  const claims: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(payload)) {
    if (k === '_sd' || k === '_sd_alg' || k === 'cnf' || k === 'status') continue;
    claims[k] = v;
  }

  for (const encoded of disclosures) {
    if (!sdDigests.has(sha256Base64Url(encoded))) return { valid: false, reason: 'disclosure_digest_mismatch' };
    let decoded: unknown;
    try {
      decoded = JSON.parse(base64UrlDecode(encoded).toString('utf8'));
    } catch {
      return { valid: false, reason: 'malformed_disclosure' };
    }
    if (!Array.isArray(decoded) || decoded.length !== 3 || typeof decoded[0] !== 'string' || typeof decoded[1] !== 'string') {
      return { valid: false, reason: 'invalid_disclosure_tuple' };
    }
    const [, claimName, claimValue] = decoded;
    if (['_sd', '...', 'iss', 'exp', 'cnf'].includes(claimName)) {
      return { valid: false, reason: 'forbidden_disclosed_claim' };
    }
    claims[claimName] = claimValue;
  }

  let holderJwkThumbprint: string | undefined;
  const cnfJwk = (payload.cnf as { jwk?: JsonWebKey } | undefined)?.jwk;
  if (requireKb || kbJwt.length > 0) {
    if (!kbJwt) return { valid: false, reason: 'key_binding_required' };
    if (!cnfJwk) return { valid: false, reason: 'missing_holder_cnf_jwk' };
    const verifiedKb = verifyJwsWithJwk(kbJwt, cnfJwk);
    if (!verifiedKb) return { valid: false, reason: 'invalid_key_binding_signature' };
    if (verifiedKb.header.typ !== 'kb+jwt') return { valid: false, reason: 'invalid_key_binding_typ' };
    if (verifiedKb.payload.aud !== options.expectedAudience) return { valid: false, reason: 'key_binding_audience_mismatch' };
    if (verifiedKb.payload.nonce !== options.expectedNonce) return { valid: false, reason: 'key_binding_nonce_mismatch' };
    const sdJwtWithoutKb = `${segments.slice(0, -1).join('~')}~`;
    if (verifiedKb.payload.sd_hash !== sha256Base64Url(sdJwtWithoutKb)) {
      return { valid: false, reason: 'key_binding_sd_hash_mismatch' };
    }
    holderJwkThumbprint = jwkThumbprint(cnfJwk);
  }

  return {
    valid: true,
    issuerId: iss,
    issuerCountry: issuerEntry.country,
    vct,
    statusListVersion,
    holderJwkThumbprint,
    claims,
  };
}

function signJwtWithKey(
  header: Record<string, unknown>,
  payload: Record<string, unknown>,
  privateKey: KeyObject,
  alg: 'EdDSA' | 'ES256'
): string {
  const h = base64UrlEncode(JSON.stringify({ ...header, alg }));
  const p = base64UrlEncode(JSON.stringify(payload));
  const input = Buffer.from(`${h}.${p}`, 'ascii');
  const sig =
    alg === 'EdDSA'
      ? cryptoSign(null, input, privateKey)
      : cryptoSign('sha256', input, { key: privateKey, dsaEncoding: 'ieee-p1363' });
  return `${h}.${p}.${sig.toString('base64url')}`;
}

export function issueTestSdJwtVc(params: {
  issuerId: string;
  vct: string;
  issuerPrivateKey: KeyObject;
  issuerAlg: 'EdDSA' | 'ES256';
  disclosableClaims: Record<string, unknown>;
  disclosedKeys?: string[];
  holderPublicJwk?: JsonWebKey;
  holderPrivateKey?: KeyObject;
  holderAlg?: 'EdDSA' | 'ES256';
  audience?: string;
  nonce?: string;
  expiresInSeconds?: number;
  statusList?: { uri: string; idx: number };
  nowSec?: number;
}): string {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const allDisclosures: Array<{ key: string; encoded: string; digest: string }> = [];

  for (const [idx, [key, value]] of Object.entries(params.disclosableClaims).entries()) {
    const salt = `salt_${idx}_${createHash('sha256').update(`${key}:${nowSec}`).digest('hex').slice(0, 16)}`;
    const encoded = base64UrlEncode(JSON.stringify([salt, key, value]));
    allDisclosures.push({ key, encoded, digest: sha256Base64Url(encoded) });
  }

  const issuerPayload: Record<string, unknown> = {
    iss: params.issuerId,
    vct: params.vct,
    iat: nowSec,
    exp: nowSec + (params.expiresInSeconds ?? 3600),
    _sd_alg: 'sha-256',
    _sd: allDisclosures.map((d) => d.digest),
    ...(params.holderPublicJwk ? { cnf: { jwk: params.holderPublicJwk } } : {}),
    ...(params.statusList ? { status: { status_list: params.statusList } } : {}),
  };

  const issuerJwt = signJwtWithKey({ typ: 'dc+sd-jwt' }, issuerPayload, params.issuerPrivateKey, params.issuerAlg);
  const selectedKeys = new Set(params.disclosedKeys ?? Object.keys(params.disclosableClaims));
  const selectedEncoded = allDisclosures.filter((d) => selectedKeys.has(d.key)).map((d) => d.encoded);
  const prefix = `${[issuerJwt, ...selectedEncoded].join('~')}~`;

  if (params.holderPrivateKey && params.holderAlg && params.audience && params.nonce) {
    const kbJwt = signJwtWithKey(
      { typ: 'kb+jwt' },
      { iat: nowSec, aud: params.audience, nonce: params.nonce, sd_hash: sha256Base64Url(prefix) },
      params.holderPrivateKey,
      params.holderAlg
    );
    return `${prefix}${kbJwt}`;
  }
  return prefix;
}
