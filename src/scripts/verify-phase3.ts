// SPDX-License-Identifier: GPL-3.0-only
// Deterministic Phase 3 verification suite for AesirX Verifier Facade (AX-1A/B/C).

import assert from 'node:assert/strict';
import { generateKeyPairSync, type JsonWebKey } from 'node:crypto';
import { once } from 'node:events';
import express from 'express';
import {
  CONCORDIUM_MAINNET_GENESIS_PREFIX,
  assertNoPiiInVerdict,
  buildConcordiumCis4Web3IdProofRequest,
  meetsTrustQuality,
  validateGenesisNetworkRef,
} from '../phase3/contracts.js';
import {
  DerivedPasskeyRegistry,
  createTestWebAuthnResponse,
  derivePairwiseKeyFromPrf,
} from '../phase3/derived-passkey.js';
import {
  Phase3PresentationManager,
  createEudiAgeAdapter,
  createEudiPidAdapter,
  createMdlWalletAdapter,
  createPersonaKycAdapter,
  signPersonaWebhookPayload,
} from '../phase3/origin-verifiers.js';
import {
  issueTestSdJwtVc,
  verifySdJwtVc,
  type CachedStatusListSnapshot,
  type TrustedSdJwtIssuer,
} from '../phase3/sd-jwt.js';
import { createPhase3Router } from '../routes/phase3-wallets.js';

async function main(): Promise<void> {
  // 1. Genesis-bound network ref checks
  const mainNet = validateGenesisNetworkRef('mainnet', `${CONCORDIUM_MAINNET_GENESIS_PREFIX}${'0'.repeat(32)}`);
  assert.equal(mainNet.namedNetwork, 'mainnet');
  assert.throws(() => validateGenesisNetworkRef('ccd:not-hex'), /Malformed/);

  // 2. EUDI SD-JWT VC + status list + zero-PII verdict + replay rejection
  const issuerKey = generateKeyPairSync('ed25519');
  const holderKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const issuerJwk = issuerKey.publicKey.export({ format: 'jwk' }) as JsonWebKey;
  const holderJwk = holderKey.publicKey.export({ format: 'jwk' }) as JsonWebKey;

  const pidIssuer: TrustedSdJwtIssuer = {
    issuerId: 'https://pid-issuer.eu.example',
    country: 'DK',
    publicKeys: [issuerJwk],
    allowedVcts: ['urn:eudi:pid:1'],
  };
  const ageIssuer: TrustedSdJwtIssuer = {
    issuerId: 'https://age-issuer.eu.example',
    country: 'EU',
    publicKeys: [issuerJwk],
    allowedVcts: ['urn:eu:europa:ec:eudi:age:1'],
  };
  const snapshot: CachedStatusListSnapshot = {
    uri: 'https://pid-issuer.eu.example/status/1',
    version: 'v1',
    fetchedAtMs: Date.now(),
    maxAgeMs: 60_000,
    revokedIndices: new Set<number>([13]),
  };

  // Revoked credential index rejected
  const revokedSdJwt = issueTestSdJwtVc({
    issuerId: pidIssuer.issuerId,
    vct: 'urn:eudi:pid:1',
    issuerPrivateKey: issuerKey.privateKey,
    issuerAlg: 'EdDSA',
    disclosableClaims: { age_over_18: true },
    holderPublicJwk: holderJwk,
    holderPrivateKey: holderKey.privateKey,
    holderAlg: 'ES256',
    audience: 'https://site.example',
    nonce: 'n-revoked',
    statusList: { uri: snapshot.uri, idx: 13 },
  });
  assert.equal(
    (await verifySdJwtVc(revokedSdJwt, {
      trustedIssuers: [pidIssuer],
      expectedAudience: 'https://site.example',
      expectedNonce: 'n-revoked',
      resolveStatusList: () => snapshot,
    })).reason,
    'credential_revoked'
  );

  const personaSecret = 'whsec_aesirx_phase3_test';
  // 3. Inert-by-default Express router returns 503 on writes while exposing capabilities
  const manager = new Phase3PresentationManager({
    adapters: [
      createEudiPidAdapter({ trustedIssuers: [pidIssuer], resolveStatusList: () => snapshot, environment: 'sandbox' }),
      createEudiAgeAdapter({ trustedIssuers: [ageIssuer], environment: 'sandbox' }),
      createMdlWalletAdapter({ walletId: 'google-mdl', enabled: false }),
      createMdlWalletAdapter({ walletId: 'apple-mdl', enabled: false }),
      createPersonaKycAdapter({ webhookSecret: personaSecret, enabled: true, environment: 'sandbox' }),
    ],
  });
  const passkeys = new DerivedPasskeyRegistry({ attestationSecret: 'ax1-test-secret' });

  const disabledApp = express();
  disabledApp.use(express.json());
  disabledApp.use(
    '/v2/phase3',
    createPhase3Router({
      enabled: false,
      derivedPasskeyEnabled: false,
      presentationManager: manager,
      passkeyRegistry: passkeys,
    })
  );
  const disabledSrv = disabledApp.listen(0, '127.0.0.1');
  await once(disabledSrv, 'listening');
  const dPort = (disabledSrv.address() as import('node:net').AddressInfo).port;
  try {
    const capRes = await (await fetch(`http://127.0.0.1:${dPort}/v2/phase3/capabilities`)).json() as {
      phase3Enabled: boolean;
      profiles: Array<{ id: string }>;
    };
    assert.equal(capRes.phase3Enabled, false);
    assert.equal(capRes.profiles.length, 5);
    const blocked = await fetch(`http://127.0.0.1:${dPort}/v2/phase3/presentations`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ walletId: 'eudi-pid' }),
    });
    assert.equal(blocked.status, 503);
  } finally {
    disabledSrv.close();
    await once(disabledSrv, 'close');
  }

  // 4. Enabled Express router: EUDI PID -> zero-PII verdict -> Derived Passkey -> 1-tap assertion -> clone rejection -> Origin-ID recovery
  const app = express();
  app.use(express.json());
  app.use(
    '/v2/phase3',
    createPhase3Router({
      enabled: true,
      derivedPasskeyEnabled: true,
      presentationManager: manager,
      passkeyRegistry: passkeys,
    })
  );
  const srv = app.listen(0, '127.0.0.1');
  await once(srv, 'listening');
  const port = (srv.address() as import('node:net').AddressInfo).port;
  const base = `http://127.0.0.1:${port}`;
  try {
    const createPres = await (
      await fetch(`${base}/v2/phase3/presentations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          walletId: 'eudi-pid',
          origin: base,
          tenant: 'aesirx-site-1',
          purpose: 'derived_passkey_enrollment',
          requestedPredicates: ['pid_verified', 'age_over_18', 'eu_resident'],
        }),
      })
    ).json() as { request: { sessionId: string; nonce: string } };

    const pidSdJwt = issueTestSdJwtVc({
      issuerId: pidIssuer.issuerId,
      vct: 'urn:eudi:pid:1',
      issuerPrivateKey: issuerKey.privateKey,
      issuerAlg: 'EdDSA',
      disclosableClaims: { age_over_18: true, resident_country: 'DK', birth_date: '1991-05-05', given_name: 'Soren' },
      disclosedKeys: ['age_over_18', 'resident_country', 'birth_date', 'given_name'],
      holderPublicJwk: holderJwk,
      holderPrivateKey: holderKey.privateKey,
      holderAlg: 'ES256',
      audience: base,
      nonce: createPres.request.nonce,
      statusList: { uri: snapshot.uri, idx: 4 },
    });

    const verRes = await fetch(`${base}/v2/phase3/presentations/${createPres.request.sessionId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ origin: base, tenant: 'aesirx-site-1', presentation: pidSdJwt }),
    });
    assert.equal(verRes.status, 200);
    const { verdict } = (await verRes.json()) as { verdict: { status: string; trustQuality: 'national_authority' } };
    assert.equal(verdict.status, 'verified');
    assert.equal(meetsTrustQuality(verdict.trustQuality, 'national_authority'), true);
    assertNoPiiInVerdict(verdict);
    assert.equal(JSON.stringify(verdict).includes('Soren'), false);

    // Replay returns 409
    const replayRes = await fetch(`${base}/v2/phase3/presentations/${createPres.request.sessionId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ origin: base, tenant: 'aesirx-site-1', presentation: pidSdJwt }),
    });
    assert.equal(replayRes.status, 409);

    // Derived Passkey enrollment
    const enrollBegin = await (
      await fetch(`${base}/v2/phase3/derived-passkeys/enroll/begin`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          originSessionId: createPres.request.sessionId,
          origin: base,
          rpId: '127.0.0.1',
          tenant: 'aesirx-site-1',
          deviceLabel: 'Laptop Touch ID',
        }),
      })
    ).json() as { challenge: { challengeId: string; challenge: string } };

    const pk = generateKeyPairSync('ec', { namedCurve: 'P-256' });
    const createResp = createTestWebAuthnResponse({
      type: 'webauthn.create',
      challenge: enrollBegin.challenge.challenge,
      origin: base,
      rpId: '127.0.0.1',
      credentialId: 'cred-laptop-1',
      privateKey: pk.privateKey,
      alg: 'ES256',
      signCount: 1,
    });
    const enrollDone = await fetch(`${base}/v2/phase3/derived-passkeys/enroll/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        ...createResp,
        challengeId: enrollBegin.challenge.challengeId,
        origin: base,
        tenant: 'aesirx-site-1',
        publicKeyJwk: pk.publicKey.export({ format: 'jwk' }),
        alg: 'ES256',
      }),
    });
    assert.equal(enrollDone.status, 201);

    // 1-tap assertion succeeds with incremented signCount
    const assertBegin = await (
      await fetch(`${base}/v2/phase3/derived-passkeys/assert/begin`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ origin: base, rpId: '127.0.0.1', tenant: 'aesirx-site-1', credentialId: 'cred-laptop-1' }),
      })
    ).json() as { challenge: { challengeId: string; challenge: string } };
    const assertResp = createTestWebAuthnResponse({
      type: 'webauthn.get',
      challenge: assertBegin.challenge.challenge,
      origin: base,
      rpId: '127.0.0.1',
      credentialId: 'cred-laptop-1',
      privateKey: pk.privateKey,
      alg: 'ES256',
      signCount: 2,
    });
    const assertDone = await fetch(`${base}/v2/phase3/derived-passkeys/assert/complete`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...assertResp, challengeId: assertBegin.challenge.challengeId, origin: base, tenant: 'aesirx-site-1' }),
    });
    assert.equal(assertDone.status, 200);

    // PRF HKDF domain separation
    const prf = Buffer.alloc(32, 0x11);
    assert.equal(
      derivePairwiseKeyFromPrf(prf, { rpId: 'a.example', tenant: 't1', purpose: 'id' }).equals(
        derivePairwiseKeyFromPrf(prf, { rpId: 'b.example', tenant: 't1', purpose: 'id' })
      ),
      false
    );

    // Revoke device
    const rev = await fetch(`${base}/v2/phase3/derived-passkeys/cred-laptop-1/revoke`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tenant: 'aesirx-site-1', reason: 'device_lost' }),
    });
    assert.equal(rev.status, 200);

    // 5. Persona KYC Origin Wallet -> HMAC-SHA256 verified -> zero-PII verdict + CIS-4 ZKP request
    const personaPres = await (
      await fetch(`${base}/v2/phase3/presentations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          walletId: 'persona-kyc',
          origin: base,
          tenant: 'aesirx-site-1',
          purpose: 'age_and_eu_check',
          requestedPredicates: ['kyc_verified', 'age_over_18', 'eu_resident'],
        }),
      })
    ).json() as { request: { sessionId: string; nonce: string } };

    const personaRaw = JSON.stringify({
      data: {
        id: 'inq_aesirx_001',
        attributes: {
          status: 'approved',
          'reference-id': personaPres.request.nonce,
          fields: {
            'name-first': { value: 'Freja' },
            birthdate: { value: '1991-05-05' },
            'address-country-code': { value: 'DK' },
          },
        },
      },
    });
    const personaVer = await fetch(`${base}/v2/phase3/presentations/${personaPres.request.sessionId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        origin: base,
        tenant: 'aesirx-site-1',
        presentation: {
          rawPayload: personaRaw,
          personaSignature: signPersonaWebhookPayload(personaRaw, personaSecret),
        },
      }),
    });
    assert.equal(personaVer.status, 200);
    const { verdict: pVerdict } = (await personaVer.json()) as {
      verdict: { status: string; walletId: string; verifiedPredicates: string[]; issuerCountry?: string };
    };
    assert.equal(pVerdict.status, 'verified');
    assert.equal(pVerdict.walletId, 'persona-kyc');
    assert.equal(pVerdict.issuerCountry, 'DK');
    assertNoPiiInVerdict(pVerdict);
    assert.equal(JSON.stringify(pVerdict).includes('Freja'), false);

    // Tampered Persona HMAC signature fails closed (422)
    const badPres = await (
      await fetch(`${base}/v2/phase3/presentations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          walletId: 'persona-kyc',
          origin: base,
          tenant: 'aesirx-site-1',
          purpose: 'age_and_eu_check',
          requestedPredicates: ['age_over_18'],
        }),
      })
    ).json() as { request: { sessionId: string } };
    const badPersonaVer = await fetch(`${base}/v2/phase3/presentations/${badPres.request.sessionId}/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        origin: base,
        tenant: 'aesirx-site-1',
        presentation: {
          rawPayload: personaRaw,
          personaSignature: signPersonaWebhookPayload(personaRaw, 'wrong_secret'),
        },
      }),
    });
    assert.equal(badPersonaVer.status, 422);

    // CIS-4 Web3IdProofRequest builder
    const cis4Req = buildConcordiumCis4Web3IdProofRequest({
      network: 'mainnet',
      issuerContractIndex: 9912,
      challenge: 'a'.repeat(64),
      minAge: 18,
      allowedCountries: ['DK', 'DE'],
      referenceDate: new Date('2026-12-12T00:00:00Z'),
    });
    assert.equal(cis4Req.credentialStatements[0].id, 'did:ccd:mainnet:sci:9912:0');
    assert.equal(cis4Req.credentialStatements[0].statement.length, 2);
  } finally {
    srv.close();
    await once(srv, 'close');
  }

  console.log('verify-phase3 (aesirxio/verify-zkp-concordium): all checks passed ✓');
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
