export interface ServerConfig {
  readonly port: number;
  readonly host: string;
  readonly databasePath: string;
  readonly defaultOrg: string;
  readonly githubWebhookSecret: string;
  readonly apiKey: string;
  readonly polarWebhookSecret: string;
  readonly logLevel: 'info' | 'warn' | 'error' | 'silent';
}

export function loadConfigFromEnv(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const portRaw = Number.parseInt(env.PORT ?? '8790', 10);
  const port = Number.isInteger(portRaw) && portRaw > 0 && portRaw <= 65535 ? portRaw : 8790;
  const logLevelRaw = (env.LOG_LEVEL ?? 'info').toLowerCase();
  const logLevel =
    logLevelRaw === 'info' ||
    logLevelRaw === 'warn' ||
    logLevelRaw === 'error' ||
    logLevelRaw === 'silent'
      ? logLevelRaw
      : 'info';

  return {
    port,
    host: env.HOST?.trim() || '127.0.0.1',
    databasePath: env.DATABASE_PATH?.trim() || './data/craguard.sqlite',
    defaultOrg: env.DEFAULT_ORG?.trim() || 'default-org',
    githubWebhookSecret: env.GITHUB_WEBHOOK_SECRET ?? '',
    apiKey: env.CRAGUARD_API_KEY ?? '',
    polarWebhookSecret: env.POLAR_WEBHOOK_SECRET ?? '',
    logLevel
  };
}
