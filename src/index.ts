import express from 'express';
import cors from 'cors';

import {
  CORS_ORIGINS,
  NETWORK,
  NODE_ENV,
  PHASE3_APPLE_MDL_ENABLED,
  PHASE3_ATTESTATION_SECRET,
  PHASE3_DERIVED_PASSKEY_ENABLED,
  PHASE3_EUDI_ENABLED,
  PHASE3_GOOGLE_MDL_ENABLED,
  PHASE3_PERSONA_ENABLED,
  PHASE3_PERSONA_WEBHOOK_SECRET,
  PHASE3_TRUSTED_ISSUERS_JSON,
  PHASE3_WALLETS_ENABLED,
  PORT,
  VERIFIER_SERVICE_URL,
} from './config.js';
import { createRoute } from './routes/create.js';
import { verifyRoute } from './routes/verify.js';
import { statusRoute } from './routes/status.js';
import proofsDirectRouter from './routes/proofs-direct.js';
import proofsBatchRouter from './routes/proofs-batch.js';
import proofsVerifyRouter from './routes/proofs-verify.js';
import usageRouter from './routes/usage.js';
import { createPhase3Router } from './routes/phase3-wallets.js';
import { DerivedPasskeyRegistry } from './phase3/derived-passkey.js';
import {
  Phase3PresentationManager,
  createConcordiumIdpAdapter,
  createEudiAgeAdapter,
  createEudiPidAdapter,
  createMdlWalletAdapter,
  createPersonaKycAdapter,
} from './phase3/origin-verifiers.js';
import type { TrustedSdJwtIssuer } from './phase3/sd-jwt.js';
import { errorHandler } from './middleware/errors.js';

const app = express();

app.disable('x-powered-by');

// JSON parser that also retains the raw bytes — required for HMAC verification.
app.use(
  express.json({
    limit: '1mb',
    verify: (req, _res, buf) => {
      (req as express.Request).rawBody = Buffer.from(buf);
    },
  })
);

const corsOptions: cors.CorsOptions = CORS_ORIGINS.includes('*')
  ? { origin: true, credentials: false }
  : { origin: CORS_ORIGINS, credentials: false };
app.use(cors(corsOptions));

app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    network: NETWORK,
    verifierServiceUrl: VERIFIER_SERVICE_URL,
  });
});

// Legacy wallet flow (Concordium Verify & Access).
app.post('/verification/create', createRoute);
app.post('/verification/verify', verifyRoute);
app.get('/verification/status/:sessionId', statusRoute);

// AesirX Proof Service v1.
app.use('/v1', proofsDirectRouter);
app.use('/v1', proofsBatchRouter);
app.use('/v1', proofsVerifyRouter);
app.use('/v1', usageRouter);

// Phase 3 Origin Wallets & Trust-Inherited Derived Passkeys (AX-1A/B/C, inert by default).
let phase3TrustedIssuers: TrustedSdJwtIssuer[] = [];
try {
  const parsed = JSON.parse(PHASE3_TRUSTED_ISSUERS_JSON);
  if (Array.isArray(parsed)) phase3TrustedIssuers = parsed as TrustedSdJwtIssuer[];
} catch {
  phase3TrustedIssuers = [];
}
const phase3Manager = new Phase3PresentationManager({
  adapters: [
    createConcordiumIdpAdapter({ enabled: false, environment: NETWORK === 'mainnet' ? 'production' : 'testnet' }),
    createEudiPidAdapter({ trustedIssuers: phase3TrustedIssuers, enabled: PHASE3_EUDI_ENABLED && phase3TrustedIssuers.length > 0 }),
    createEudiAgeAdapter({ trustedIssuers: phase3TrustedIssuers, enabled: PHASE3_EUDI_ENABLED && phase3TrustedIssuers.length > 0 }),
    createMdlWalletAdapter({ walletId: 'google-mdl', enabled: PHASE3_GOOGLE_MDL_ENABLED && false }),
    createMdlWalletAdapter({ walletId: 'apple-mdl', enabled: PHASE3_APPLE_MDL_ENABLED && false }),
    createPersonaKycAdapter({
      webhookSecret: PHASE3_PERSONA_WEBHOOK_SECRET,
      enabled: PHASE3_PERSONA_ENABLED && Boolean(PHASE3_PERSONA_WEBHOOK_SECRET),
      environment: NETWORK === 'mainnet' ? 'production' : 'sandbox',
    }),
  ],
});
const phase3PasskeyRegistry = new DerivedPasskeyRegistry({
  attestationSecret: PHASE3_ATTESTATION_SECRET || undefined,
});
app.use(
  '/v2/phase3',
  createPhase3Router({
    enabled: PHASE3_WALLETS_ENABLED,
    derivedPasskeyEnabled: PHASE3_DERIVED_PASSKEY_ENABLED,
    presentationManager: phase3Manager,
    passkeyRegistry: phase3PasskeyRegistry,
  })
);

app.use(errorHandler);

app.listen(PORT, () => {
  // eslint-disable-next-line no-console
  console.log(
    `[web3-id-verify] listening on :${PORT} (${NODE_ENV}, network=${NETWORK}, verifier=${VERIFIER_SERVICE_URL}, cors=${CORS_ORIGINS.join(',')})`
  );
});
