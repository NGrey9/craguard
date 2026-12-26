import { createHmac, timingSafeEqual } from 'node:crypto';
import type {
  AlertProvider,
  BillingStatus,
  EditableOrgPolicyInput,
  PlanTier
} from '../core/types.js';

export interface PlanEntitlement {
  readonly plan: PlanTier;
  readonly isEnterprise: boolean;
  readonly maxPrivateRepos: number;
  readonly monthlyPriceUsd: number;
  readonly label: string;
}

export const PLAN_ENTITLEMENTS: Readonly<Record<PlanTier, PlanEntitlement>> = {
  free: {
    plan: 'free',
    isEnterprise: false,
    maxPrivateRepos: 1,
    monthlyPriceUsd: 0,
    label: 'Free ($0 · 1 private repo · unlimited public)'
  },
  pro: {
    plan: 'pro',
    isEnterprise: false,
    maxPrivateRepos: 10,
    monthlyPriceUsd: 29,
    label: 'Pro Org ($29/mo · 10 private repos · unlimited devs)'
  },
  scale: {
    plan: 'scale',
    isEnterprise: true,
    maxPrivateRepos: 10000,
    monthlyPriceUsd: 79,
    label: 'Scale ($79/mo · Unlimited repos + ENISA 24h alerts)'
  }
};

/**
 * Protected billing / privilege fields that MUST NEVER be writable via PUT /api/org/policy.
 * Any attempt returns HTTP 403 Forbidden + immutable audit entry.
 */
export const FORBIDDEN_POLICY_FIELDS = new Set<string>([
  'plan',
  'tier',
  'isEnterprise',
  'is_enterprise',
  'enterprise',
  'maxPrivateRepos',
  'max_private_repos',
  'billingStatus',
  'billing_status',
  'polarSubscriptionId',
  'polar_subscription_id',
  'polarCustomerId',
  'polar_customer_id',
  'subscription',
  'entitlements',
  'isAdmin',
  'is_admin',
  'role',
  'org'
]);

export const ALLOWED_POLICY_FIELDS = new Set<keyof EditableOrgPolicyInput>([
  'manufacturerName',
  'csirtMemberState',
  'securityContactEmail',
  'alertWebhookUrl',
  'alertProvider',
  'enisa24hAutoAlert',
  'notifyNonKev'
]);

export type PolicyValidationResult =
  | { readonly ok: true; readonly patch: EditableOrgPolicyInput }
  | {
      readonly ok: false;
      readonly statusCode: 400 | 403;
      readonly error: string;
      readonly forbiddenKeys?: string[];
    };

const MEMBER_STATE_RE = /^[A-Z]{2}$/;
const SIMPLE_EMAIL_RE = /^[^\s@<>]{1,64}@[^\s@<>]{1,190}\.[^\s@<>]{2,32}$/;

/**
 * Strictly whitelists PUT /api/org/policy payloads.
 * Returns 403 Forbidden if caller tries to self-upgrade plan or supply privileged fields.
 */
export function validatePolicyUpdatePayload(body: unknown): PolicyValidationResult {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { ok: false, statusCode: 400, error: 'Policy payload must be a JSON object.' };
  }

  const record = body as Record<string, unknown>;
  const keys = Object.keys(record);

  const forbiddenFound = keys.filter(
    (key) => FORBIDDEN_POLICY_FIELDS.has(key) || FORBIDDEN_POLICY_FIELDS.has(key.toLowerCase())
  );
  if (forbiddenFound.length > 0) {
    return {
      ok: false,
      statusCode: 403,
      error: `Forbidden billing/entitlement field(s) in policy update: ${forbiddenFound.join(', ')}. Plan upgrades require verified Polar.sh billing.`,
      forbiddenKeys: forbiddenFound
    };
  }

  const unknownKeys = keys.filter(
    (key) => !ALLOWED_POLICY_FIELDS.has(key as keyof EditableOrgPolicyInput)
  );
  if (unknownKeys.length > 0) {
    return {
      ok: false,
      statusCode: 400,
      error: `Unknown policy field(s): ${unknownKeys.join(', ')}.`
    };
  }

  const patch: EditableOrgPolicyInput = {};

  if (record.manufacturerName !== undefined) {
    if (typeof record.manufacturerName !== 'string') {
      return { ok: false, statusCode: 400, error: 'Field "manufacturerName" must be a string.' };
    }
    const trimmed = record.manufacturerName.trim();
    if (trimmed.length === 0 || trimmed.length > 120 || /[\r\n\0]/.test(trimmed)) {
      return {
        ok: false,
        statusCode: 400,
        error: 'Field "manufacturerName" must be 1..120 printable characters.'
      };
    }
    patch.manufacturerName = trimmed;
  }

  if (record.csirtMemberState !== undefined) {
    if (typeof record.csirtMemberState !== 'string') {
      return { ok: false, statusCode: 400, error: 'Field "csirtMemberState" must be a 2-letter code.' };
    }
    const upper = record.csirtMemberState.trim().toUpperCase();
    if (!MEMBER_STATE_RE.test(upper)) {
      return {
        ok: false,
        statusCode: 400,
        error: 'Field "csirtMemberState" must be a 2-letter ISO/EU country code (e.g. DE, FR, NL, IE).'
      };
    }
    patch.csirtMemberState = upper;
  }

  if (record.securityContactEmail !== undefined) {
    if (record.securityContactEmail !== null && typeof record.securityContactEmail !== 'string') {
      return { ok: false, statusCode: 400, error: 'Field "securityContactEmail" must be a string or null.' };
    }
    const trimmed =
      typeof record.securityContactEmail === 'string' ? record.securityContactEmail.trim() : null;
    if (trimmed && !SIMPLE_EMAIL_RE.test(trimmed)) {
      return { ok: false, statusCode: 400, error: 'Field "securityContactEmail" is not a valid email address.' };
    }
    patch.securityContactEmail = trimmed && trimmed.length > 0 ? trimmed : null;
  }

  if (record.alertProvider !== undefined) {
    if (
      record.alertProvider !== 'slack' &&
      record.alertProvider !== 'discord' &&
      record.alertProvider !== 'json'
    ) {
      return {
        ok: false,
        statusCode: 400,
        error: 'Field "alertProvider" must be "slack", "discord", or "json".'
      };
    }
    patch.alertProvider = record.alertProvider as AlertProvider;
  }

  if (record.alertWebhookUrl !== undefined) {
    if (record.alertWebhookUrl !== null && typeof record.alertWebhookUrl !== 'string') {
      return { ok: false, statusCode: 400, error: 'Field "alertWebhookUrl" must be a string URL or null.' };
    }
    const trimmed = typeof record.alertWebhookUrl === 'string' ? record.alertWebhookUrl.trim() : null;
    patch.alertWebhookUrl = trimmed && trimmed.length > 0 ? trimmed : null;
  }

  const boolFields: readonly ('enisa24hAutoAlert' | 'notifyNonKev')[] = [
    'enisa24hAutoAlert',
    'notifyNonKev'
  ];
  for (const field of boolFields) {
    if (record[field] !== undefined) {
      if (typeof record[field] !== 'boolean') {
        return { ok: false, statusCode: 400, error: `Field "${field}" must be a boolean.` };
      }
      patch[field] = record[field] as boolean;
    }
  }

  return { ok: true, patch };
}

const STRICT_BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const STRICT_UNIX_TIMESTAMP_RE = /^\d{1,12}$/;

/**
 * Decodes Polar.sh / Standard Webhooks signing secret:
 * - Standard Webhooks `whsec_<base64>` strictly validates canonical Base64 and decodes raw bytes.
 * - Rejects malformed/non-canonical `whsec_` base64.
 */
export function decodePolarWebhookKey(secret: string): Buffer | null {
  if (!secret) return null;
  if (secret.startsWith('whsec_')) {
    const encoded = secret.slice(6);
    if (encoded.length === 0 || encoded.length % 4 !== 0 || !STRICT_BASE64_RE.test(encoded)) {
      return null;
    }
    const decoded = Buffer.from(encoded, 'base64');
    if (decoded.length === 0 || decoded.toString('base64') !== encoded) {
      return null;
    }
    return decoded;
  }
  return Buffer.from(secret, 'utf8');
}

/**
 * Verifies Polar.sh Standard Webhooks signature (`webhook-id`, `webhook-timestamp`, `webhook-signature`)
 * with strict `whsec_<base64>` decoding, strict `/^\d{1,12}$/` timestamp validation, and <=300s replay guard.
 */
export function verifyPolarWebhookSignature(params: {
  rawBody: Buffer;
  secret: string;
  webhookId?: string;
  webhookTimestamp?: string;
  webhookSignature?: string;
  legacySignature?: string;
  nowSeconds?: number;
}): { valid: boolean; reason?: string } {
  if (!params.secret) {
    return { valid: false, reason: 'Polar webhook secret is not configured.' };
  }

  const keyBytes = decodePolarWebhookKey(params.secret);
  if (!keyBytes || keyBytes.length === 0) {
    return { valid: false, reason: 'Invalid Polar webhook signing secret (malformed whsec_ base64).' };
  }

  if (params.webhookSignature && params.webhookId && params.webhookTimestamp) {
    const tsRaw = params.webhookTimestamp.trim();
    if (!STRICT_UNIX_TIMESTAMP_RE.test(tsRaw)) {
      return {
        valid: false,
        reason: 'Malformed Polar webhook timestamp (must be integer Unix seconds).'
      };
    }
    const ts = Number.parseInt(tsRaw, 10);
    const nowSec = params.nowSeconds ?? Math.floor(Date.now() / 1000);
    if (!Number.isSafeInteger(ts) || Math.abs(nowSec - ts) > 300) {
      return { valid: false, reason: 'Polar webhook timestamp outside 300-second replay window.' };
    }

    const signedContent = `${params.webhookId}.${tsRaw}.${params.rawBody.toString('utf8')}`;
    const expectedBase64 = createHmac('sha256', keyBytes).update(signedContent).digest('base64');
    const expectedBuf = Buffer.from(expectedBase64, 'utf8');

    const candidates = params.webhookSignature.split(' ').filter((s) => s.startsWith('v1,'));
    for (const candidate of candidates) {
      const provided = candidate.slice(3);
      const providedBuf = Buffer.from(provided, 'utf8');
      if (providedBuf.length === expectedBuf.length && timingSafeEqual(providedBuf, expectedBuf)) {
        return { valid: true };
      }
    }
    return { valid: false, reason: 'Polar Standard Webhook signature mismatch.' };
  }

  if (params.legacySignature) {
    if (!/^sha256=[0-9a-f]{64}$/i.test(params.legacySignature)) {
      return { valid: false, reason: 'Malformed Polar HMAC signature format.' };
    }
    const expectedHex = createHmac('sha256', keyBytes).update(params.rawBody).digest('hex');
    const providedBuf = Buffer.from(params.legacySignature.slice(7).toLowerCase(), 'hex');
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    if (providedBuf.length === expectedBuf.length && timingSafeEqual(providedBuf, expectedBuf)) {
      return { valid: true };
    }
    return { valid: false, reason: 'Polar HMAC signature mismatch.' };
  }

  return { valid: false, reason: 'Missing Polar webhook signature headers.' };
}

export function resolveRecognizedPlanFromPolarProduct(
  planName: string | undefined | null
): PlanEntitlement | null {
  const normalized = (planName ?? '').trim().toLowerCase();
  if (!normalized) return null;
  if (
    normalized.includes('scale') ||
    normalized.includes('unlimited') ||
    normalized.includes('enterprise') ||
    normalized.includes('audit')
  ) {
    return PLAN_ENTITLEMENTS.scale;
  }
  if (
    normalized.includes('pro') ||
    normalized.includes('team') ||
    normalized.includes('org') ||
    normalized.includes('startup')
  ) {
    return PLAN_ENTITLEMENTS.pro;
  }
  if (normalized === 'free' || normalized.includes('free tier') || normalized.includes('free plan')) {
    return PLAN_ENTITLEMENTS.free;
  }
  return null;
}

export const SUPPORTED_POLAR_SUBSCRIPTION_EVENTS = new Set<string>([
  'subscription.created',
  'subscription.updated',
  'subscription.active',
  'subscription.canceled',
  'subscription.revoked',
  'subscription.uncanceled'
]);

export interface PolarSubscriptionResolution {
  readonly shouldApply: boolean;
  readonly entitlement: PlanEntitlement;
  readonly billingStatus: BillingStatus;
  readonly reason: string;
}

/**
 * Strictly maps Polar.sh subscription webhook event + status into entitlements:
 * - Accepts ONLY the 6 `subscription.*` events (ignores checkout.updated, benefit_grant.created, order.created, etc.).
 * - NEVER grants paid tier when status is `incomplete`.
 * - NEVER downgrades an existing paid plan when `product` is omitted or unrecognized on active/trialing updates.
 * - Downgrades to `free` on `canceled`, `revoked`, `incomplete_expired`, `unpaid`, `past_due`.
 */
export function resolvePolarSubscriptionUpdate(params: {
  eventType: string;
  rawStatus?: string | null;
  productName?: string | null;
}): PolarSubscriptionResolution {
  const event = params.eventType.trim().toLowerCase();
  const status = (params.rawStatus ?? '').trim().toLowerCase();

  if (!SUPPORTED_POLAR_SUBSCRIPTION_EVENTS.has(event)) {
    return {
      shouldApply: false,
      entitlement: PLAN_ENTITLEMENTS.free,
      billingStatus: 'active',
      reason: `Ignored non-subscription Polar event "${event}".`
    };
  }

  if (
    event === 'subscription.canceled' ||
    event === 'subscription.revoked' ||
    status === 'canceled' ||
    status === 'revoked' ||
    status === 'incomplete_expired'
  ) {
    return {
      shouldApply: true,
      entitlement: PLAN_ENTITLEMENTS.free,
      billingStatus: 'canceled',
      reason: `Downgraded to free due to event="${event}" status="${status || 'canceled'}".`
    };
  }

  if (status === 'unpaid' || status === 'past_due') {
    return {
      shouldApply: true,
      entitlement: PLAN_ENTITLEMENTS.free,
      billingStatus: 'past_due',
      reason: `Downgraded to free due to payment delinquency status="${status}".`
    };
  }

  if (status === 'incomplete') {
    return {
      shouldApply: false,
      entitlement: PLAN_ENTITLEMENTS.free,
      billingStatus: 'past_due',
      reason: 'Ignored incomplete checkout; payment has not completed.'
    };
  }

  const isPaidActive =
    status === 'active' ||
    status === 'trialing' ||
    (status === '' && event === 'subscription.active');

  if (!isPaidActive) {
    return {
      shouldApply: false,
      entitlement: PLAN_ENTITLEMENTS.free,
      billingStatus: 'past_due',
      reason: `Ignored unrecognized or non-active status="${status}" for event="${event}".`
    };
  }

  const recognized = resolveRecognizedPlanFromPolarProduct(params.productName);
  if (!recognized) {
    return {
      shouldApply: false,
      entitlement: PLAN_ENTITLEMENTS.free,
      billingStatus: status === 'trialing' ? 'trialing' : 'active',
      reason: `Ignored ${event} without a recognized product/plan name (preserving existing entitlement).`
    };
  }

  return {
    shouldApply: true,
    entitlement: recognized,
    billingStatus: status === 'trialing' ? 'trialing' : 'active',
    reason: `Activated ${recognized.plan} entitlement (status="${status || 'active'}").`
  };
}
