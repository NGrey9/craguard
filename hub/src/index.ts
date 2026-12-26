import { loadConfigFromEnv } from './config.js';
import { createCraGuardServer } from './server/app.js';

async function main(): Promise<void> {
  const config = loadConfigFromEnv();
  const { app } = createCraGuardServer({
    databasePath: config.databasePath,
    githubWebhookSecret: config.githubWebhookSecret,
    apiKey: config.apiKey,
    polarWebhookSecret: config.polarWebhookSecret,
    defaultOrg: config.defaultOrg,
    logLevel: config.logLevel
  });

  const shutdown = async () => {
    await app.close();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);

  await app.listen({ port: config.port, host: config.host });
  console.log(`CRAGuard Hub listening on http://${config.host}:${config.port}`);
}

main().catch((err) => {
  console.error('CRAGuard Hub failed to start:', err);
  process.exit(1);
});
