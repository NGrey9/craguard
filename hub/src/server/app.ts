import Fastify, { type FastifyInstance, type FastifyRequest } from 'fastify';
import { ComplianceStore } from '../core/store.js';
import type { SendAlertOptions } from '../github/alerts.js';
import { STRICT_DASHBOARD_CSP } from '../security/html.js';
import { registerApiRoutes } from './routes/api.js';
import { registerUiRoutes } from './routes/ui.js';
import { registerWebhookRoutes } from './routes/webhooks.js';

export interface CreateServerOptions {
  readonly databasePath?: string;
  readonly store?: ComplianceStore;
  readonly githubWebhookSecret: string;
  readonly apiKey?: string;
  readonly polarWebhookSecret?: string;
  readonly defaultOrg?: string;
  readonly logLevel?: 'info' | 'warn' | 'error' | 'silent';
  readonly alertOptions?: SendAlertOptions;
}

export interface CraGuardServer {
  readonly app: FastifyInstance;
  readonly store: ComplianceStore;
}

interface RawBodyRequest extends FastifyRequest {
  rawBody?: Buffer;
}

export function createCraGuardServer(options: CreateServerOptions): CraGuardServer {
  const ownsStore = !options.store;
  const store = options.store ?? new ComplianceStore(options.databasePath ?? ':memory:');

  const app = Fastify({
    logger: options.logLevel === 'silent' ? false : { level: options.logLevel ?? 'warn' },
    bodyLimit: 2_097_152
  });

  // Preserve exact untouched wire bytes in request.rawBody for GitHub & Polar HMAC verification
  app.removeContentTypeParser('application/json');
  app.addContentTypeParser(
    'application/json',
    { parseAs: 'buffer' },
    (request: RawBodyRequest, body: Buffer, done) => {
      request.rawBody = body;
      if (body.length === 0) {
        done(null, {});
        return;
      }
      try {
        const parsed = JSON.parse(body.toString('utf8')) as unknown;
        done(null, parsed);
      } catch (err) {
        const parseErr = err instanceof Error ? err : new Error('Invalid JSON payload');
        (parseErr as Error & { statusCode?: number }).statusCode = 400;
        done(parseErr);
      }
    }
  );

  // Baseline security headers on every response
  app.addHook('onSend', async (_request, reply, payload) => {
    if (!reply.getHeader('x-content-type-options')) {
      reply.header('X-Content-Type-Options', 'nosniff');
    }
    if (!reply.getHeader('x-frame-options')) {
      reply.header('X-Frame-Options', 'DENY');
    }
    if (!reply.getHeader('referrer-policy')) {
      reply.header('Referrer-Policy', 'no-referrer');
    }
    if (!reply.getHeader('content-security-policy')) {
      reply.header('Content-Security-Policy', STRICT_DASHBOARD_CSP);
    }
    return payload;
  });

  const defaultOrg = options.defaultOrg ?? 'default-org';

  registerWebhookRoutes(app, {
    store,
    githubWebhookSecret: options.githubWebhookSecret,
    polarWebhookSecret: options.polarWebhookSecret ?? '',
    alertOptions: options.alertOptions
  });

  registerApiRoutes(app, {
    store,
    apiKey: options.apiKey ?? '',
    defaultOrg,
    alertOptions: options.alertOptions
  });

  registerUiRoutes(app, {
    store,
    apiKey: options.apiKey ?? '',
    defaultOrg
  });

  if (ownsStore) {
    app.addHook('onClose', async () => {
      store.close();
    });
  }

  return { app, store };
}
