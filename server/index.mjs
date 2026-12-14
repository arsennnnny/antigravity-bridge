/**
 * Local Antigravity Bridge server entrypoint.
 * Always binds strictly to 127.0.0.1 — expose only through Tailscale Serve or Cloudflare Tunnel.
 * Fail-closed: never opens a listening socket until auth.json exists with 0600 permissions.
 */

import { homedir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { AntigravityAdapter } from './antigravity.mjs';
import { createBridgeServer } from './app.mjs';
import { AuthService, loadAuthConfig } from './auth.mjs';
import { RateLimiter } from './rate-limit.mjs';

const HOST = '127.0.0.1';
const PORT = Number(process.env.BRIDGE_PORT || 8787);
const DEFAULT_AUTH_PATH = join(homedir(), '.config', 'antigravity-bridge', 'auth.json');
const AUTH_PATH = process.env.BRIDGE_AUTH_FILE || DEFAULT_AUTH_PATH;
const ALLOWED_ORIGINS =
  process.env.BRIDGE_ALLOWED_ORIGINS || 'https://arsennnnny.github.io';
const TRUST_PROXY = process.env.BRIDGE_TRUST_PROXY === '1';
const SETUP_WAIT_INTERVAL_MS = 5000;

async function waitForAuthConfig(authPath) {
  let announced = false;
  while (true) {
    try {
      return await loadAuthConfig(authPath);
    } catch (err) {
      if (err?.code === 'ENOENT') {
        if (!announced) {
          process.stderr.write(
            `[antigravity-bridge] auth config not found at ${authPath}. Run 'npm run setup' to configure login + Google Authenticator.\n`,
          );
          announced = true;
        }
        await delay(SETUP_WAIT_INTERVAL_MS);
        continue;
      }
      throw err;
    }
  }
}

async function main() {
  if (!Number.isInteger(PORT) || PORT < 1024 || PORT > 65535) {
    throw new Error(`Invalid BRIDGE_PORT: ${PORT}`);
  }

  const authConfig = await waitForAuthConfig(AUTH_PATH);
  const authService = new AuthService(authConfig, { configPath: AUTH_PATH });
  const rateLimiter = new RateLimiter();
  const antigravity = new AntigravityAdapter();

  const server = createBridgeServer({
    authService,
    rateLimiter,
    antigravity,
    allowedOrigins: ALLOWED_ORIGINS,
    trustProxy: TRUST_PROXY,
    logger: (entry) => {
      process.stderr.write(`${JSON.stringify(entry)}\n`);
    },
  });

  server.requestTimeout = 35_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  server.listen(PORT, HOST, () => {
    process.stderr.write(
      `[antigravity-bridge] listening on http://${HOST}:${PORT} (ConversationService: ${
        antigravity.hasConversationService() ? 'connected' : 'agentapi-fallback'
      })\n`,
    );
  });

  const shutdown = () => {
    server.close(() => {
      process.exit(0);
    });
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  process.stderr.write(`[antigravity-bridge] startup error: ${err.message}\n`);
  process.exit(1);
});
