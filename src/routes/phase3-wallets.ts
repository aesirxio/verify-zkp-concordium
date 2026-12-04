// SPDX-License-Identifier: GPL-3.0-only
// Express router for Phase 3 Origin Wallets & Trust-Inherited Derived Passkeys (AX-1A/B/C).
// Mounted at /v2/phase3; write mutations stay gated OFF unless PHASE3_WALLETS_ENABLED=true.

import { Router, type Request, type Response } from 'express';
import type { JsonWebKey } from 'node:crypto';
import type { OriginWalletId } from '../phase3/contracts.js';
import {
  DerivedPasskeyRegistry,
  type PasskeyAlgorithm,
} from '../phase3/derived-passkey.js';
import { Phase3PresentationManager } from '../phase3/origin-verifiers.js';

export interface Phase3RouterConfig {
  enabled: boolean;
  derivedPasskeyEnabled: boolean;
  presentationManager: Phase3PresentationManager;
  passkeyRegistry: DerivedPasskeyRegistry;
}

function resolveOrigin(req: Request): string {
  if (typeof req.body?.origin === 'string' && req.body.origin.trim()) return req.body.origin.trim();
  if (typeof req.headers.origin === 'string' && req.headers.origin.trim()) return req.headers.origin.trim();
  const host = req.headers.host || 'localhost';
  const proto = host.startsWith('localhost') || host.startsWith('127.0.0.1') ? 'http' : 'https';
  return `${proto}://${host}`;
}

function resolveTenant(req: Request): string {
  if (typeof req.body?.tenant === 'string' && req.body.tenant.trim()) return req.body.tenant.trim();
  if (typeof req.query.tenant === 'string' && req.query.tenant.trim()) return req.query.tenant.trim();
  if (typeof req.headers['x-aesirx-tenant'] === 'string' && req.headers['x-aesirx-tenant'].trim()) {
    return req.headers['x-aesirx-tenant'].trim();
  }
  return 'default';
}

export function createPhase3Router(cfg: Phase3RouterConfig): Router {
  const router = Router();

  router.get('/capabilities', (_req: Request, res: Response) => {
    res.setHeader('Cache-Control', 'no-store');
    res.json({
      phase3Enabled: cfg.enabled,
      derivedPasskeyEnabled: cfg.enabled && cfg.derivedPasskeyEnabled,
      profiles: cfg.presentationManager.listCapabilities(),
    });
  });

  const requireEnabled = (_req: Request, res: Response, next: () => void) => {
    if (!cfg.enabled) {
      res.status(503).json({
        error: 'Phase 3 Origin Wallet verification is disabled on this instance (set PHASE3_WALLETS_ENABLED=true).',
      });
      return;
    }
    next();
  };

  router.post('/presentations', requireEnabled, (req: Request, res: Response) => {
    try {
      const walletId = String(req.body?.walletId || '').trim() as OriginWalletId;
      if (!walletId) {
        res.status(400).json({ error: 'walletId is required' });
        return;
      }
      const request = cfg.presentationManager.createRequest({
        walletId,
        origin: resolveOrigin(req),
        tenant: resolveTenant(req),
        purpose: String(req.body?.purpose || 'eligibility_check'),
        policyVersion: String(req.body?.policyVersion || '1.0'),
        requestedPredicates: Array.isArray(req.body?.requestedPredicates)
          ? req.body.requestedPredicates.filter((p: unknown): p is string => typeof p === 'string')
          : [],
      });
      res.setHeader('Cache-Control', 'no-store');
      res.status(201).json({ request });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  router.post('/presentations/:sessionId/verify', requireEnabled, async (req: Request, res: Response) => {
    try {
      const verdict = await cfg.presentationManager.submitPresentation({
        sessionId: req.params.sessionId,
        origin: resolveOrigin(req),
        tenant: resolveTenant(req),
        presentation: req.body?.presentation,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.status(verdict.status === 'verified' ? 200 : 422).json({ verdict });
    } catch (err) {
      const msg = (err as Error).message;
      const status = msg.includes('not found') ? 404 : msg.includes('replay') ? 409 : 400;
      res.status(status).json({ error: msg });
    }
  });

  router.get('/presentations/:sessionId', requireEnabled, (req: Request, res: Response) => {
    const verdict = cfg.presentationManager.getVerdict(req.params.sessionId, resolveTenant(req));
    if (!verdict) {
      res.status(404).json({ error: 'Presentation session not found' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json({ verdict });
  });

  const requireDerived = (_req: Request, res: Response, next: () => void) => {
    if (!cfg.enabled || !cfg.derivedPasskeyEnabled) {
      res.status(503).json({
        error: 'Derived Passkey ID endpoints are disabled (set PHASE3_WALLETS_ENABLED=true and PHASE3_DERIVED_PASSKEY_ENABLED=true).',
      });
      return;
    }
    next();
  };

  router.post('/derived-passkeys/enroll/begin', requireDerived, (req: Request, res: Response) => {
    try {
      const origin = resolveOrigin(req);
      const tenant = resolveTenant(req);
      const rpId = typeof req.body?.rpId === 'string' && req.body.rpId.trim()
        ? req.body.rpId.trim()
        : new URL(origin).hostname;
      const originSessionId = typeof req.body?.originSessionId === 'string' ? req.body.originSessionId.trim() : '';
      const originVerdict = originSessionId
        ? cfg.presentationManager.getVerdict(originSessionId, tenant)
        : undefined;
      if (originSessionId && !originVerdict) {
        res.status(404).json({ error: 'Origin wallet session not found for tenant' });
        return;
      }
      const challenge = cfg.passkeyRegistry.beginEnrollment({
        originVerdict,
        origin,
        rpId,
        tenant,
        deviceLabel: typeof req.body?.deviceLabel === 'string' ? req.body.deviceLabel : undefined,
        allowSelfAsserted: req.body?.allowSelfAsserted === true,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.status(201).json({ challenge });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  router.post('/derived-passkeys/enroll/complete', requireDerived, (req: Request, res: Response) => {
    try {
      const alg: PasskeyAlgorithm = req.body?.alg === 'EdDSA' ? 'EdDSA' : 'ES256';
      const result = cfg.passkeyRegistry.completeEnrollment({
        challengeId: String(req.body?.challengeId || ''),
        origin: resolveOrigin(req),
        tenant: resolveTenant(req),
        credentialId: String(req.body?.credentialId || ''),
        publicKeyJwk: req.body?.publicKeyJwk as JsonWebKey,
        alg,
        clientDataJSON: String(req.body?.clientDataJSON || ''),
        authenticatorData: String(req.body?.authenticatorData || ''),
        signature: String(req.body?.signature || ''),
        prfSupported: req.body?.prfSupported === true,
        revokeCredentialIds: Array.isArray(req.body?.revokeCredentialIds)
          ? req.body.revokeCredentialIds.filter((id: unknown): id is string => typeof id === 'string')
          : undefined,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.status(201).json(result);
    } catch (err) {
      const msg = (err as Error).message;
      res.status(msg.includes('replay') ? 409 : 400).json({ error: msg });
    }
  });

  router.post('/derived-passkeys/assert/begin', requireDerived, (req: Request, res: Response) => {
    try {
      const origin = resolveOrigin(req);
      const rpId = typeof req.body?.rpId === 'string' && req.body.rpId.trim()
        ? req.body.rpId.trim()
        : new URL(origin).hostname;
      const challenge = cfg.passkeyRegistry.beginAssertion({
        origin,
        rpId,
        tenant: resolveTenant(req),
        credentialId: typeof req.body?.credentialId === 'string' ? req.body.credentialId : undefined,
        subjectKey: typeof req.body?.subjectKey === 'string' ? req.body.subjectKey : undefined,
      });
      res.setHeader('Cache-Control', 'no-store');
      res.status(201).json({ challenge });
    } catch (err) {
      res.status(400).json({ error: (err as Error).message });
    }
  });

  router.post('/derived-passkeys/assert/complete', requireDerived, (req: Request, res: Response) => {
    const outcome = cfg.passkeyRegistry.completeAssertion({
      challengeId: String(req.body?.challengeId || ''),
      origin: resolveOrigin(req),
      tenant: resolveTenant(req),
      credentialId: String(req.body?.credentialId || ''),
      clientDataJSON: String(req.body?.clientDataJSON || ''),
      authenticatorData: String(req.body?.authenticatorData || ''),
      signature: String(req.body?.signature || ''),
    });
    res.setHeader('Cache-Control', 'no-store');
    res.status(outcome.verified ? 200 : 401).json(outcome);
  });

  router.get('/derived-passkeys/devices', requireDerived, (req: Request, res: Response) => {
    const subject = typeof req.query.subject === 'string' ? req.query.subject.trim() : '';
    if (!subject) {
      res.status(400).json({ error: 'subject query parameter is required' });
      return;
    }
    res.setHeader('Cache-Control', 'no-store');
    res.json(cfg.passkeyRegistry.listDevices(subject, resolveTenant(req)));
  });

  router.post('/derived-passkeys/:credentialId/revoke', requireDerived, (req: Request, res: Response) => {
    const result = cfg.passkeyRegistry.revokeDevice({
      credentialId: req.params.credentialId,
      tenant: resolveTenant(req),
      reason: typeof req.body?.reason === 'string' ? req.body.reason : undefined,
    });
    res.setHeader('Cache-Control', 'no-store');
    res.status(result.revoked ? 200 : 404).json(result);
  });

  return router;
}
