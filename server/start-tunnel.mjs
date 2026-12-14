/**
 * Starts Cloudflare Tunnel over IPv4 HTTP/2 for Antigravity Bridge (127.0.0.1:8787).
 * - If CLOUDFLARE_TUNNEL_TOKEN is set, runs that permanent named tunnel.
 * - Otherwise provisions a fresh quick tunnel over IPv4 (avoiding broken VPN IPv6)
 *   and saves the active URL to ~/.config/antigravity-bridge/tunnel-url.txt.
 */

import { spawn } from 'node:child_process';
import { request as httpsRequest } from 'node:https';
import { chmod, mkdir, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join } from 'node:path';

const DEFAULT_CLOUDFLARED =
  process.platform === 'win32'
    ? 'cloudflared.exe'
    : join(homedir(), '.local', 'bin', 'cloudflared');
const CLOUDFLARED_BIN = process.env.CLOUDFLARED_BIN || DEFAULT_CLOUDFLARED;
const TARGET_URL = process.env.BRIDGE_TARGET_URL || 'http://127.0.0.1:8787';
const CONFIG_DIR = join(homedir(), '.config', 'antigravity-bridge');
const URL_FILE = join(CONFIG_DIR, 'tunnel-url.txt');

function requestQuickTunnelIpv4() {
  return new Promise((resolve, reject) => {
    const req = httpsRequest(
      {
        hostname: 'api.trycloudflare.com',
        port: 443,
        path: '/tunnel',
        method: 'POST',
        family: 4,
        timeout: 15_000,
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': 0,
        },
      },
      (res) => {
        const chunks = [];
        res.on('data', (chunk) => chunks.push(chunk));
        res.on('end', () => {
          const raw = Buffer.concat(chunks).toString('utf8');
          if (res.statusCode !== 200) {
            reject(new Error(`trycloudflare API returned ${res.statusCode}`));
            return;
          }
          try {
            const parsed = JSON.parse(raw);
            if (!parsed?.success || !parsed?.result?.hostname) {
              reject(new Error('Unexpected trycloudflare response'));
              return;
            }
            resolve(parsed.result);
          } catch (err) {
            reject(err);
          }
        });
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error('Quick tunnel API request timed out'));
    });
    req.on('error', reject);
    req.end();
  });
}

async function main() {
  let token = process.env.CLOUDFLARE_TUNNEL_TOKEN || '';
  let publicUrl = '';

  if (!token) {
    const quick = await requestQuickTunnelIpv4();
    publicUrl = `https://${quick.hostname}`;
    token = Buffer.from(
      JSON.stringify({
        a: quick.account_tag,
        t: quick.id,
        s: quick.secret,
      }),
      'utf8',
    ).toString('base64');

    await mkdir(CONFIG_DIR, { recursive: true, mode: 0o700 });
    await writeFile(URL_FILE, `${publicUrl}\n`, { mode: 0o600, encoding: 'utf8' });
    await chmod(URL_FILE, 0o600);
    process.stderr.write(`[antigravity-tunnel] active URL: ${publicUrl}\n`);
  }

  const child = spawn(
    CLOUDFLARED_BIN,
    [
      'tunnel',
      '--no-autoupdate',
      '--edge-ip-version',
      '4',
      '--protocol',
      'http2',
      'run',
      '--url',
      TARGET_URL,
    ],
    {
      shell: false,
      stdio: 'inherit',
      env: {
        ...process.env,
        TUNNEL_TOKEN: token,
      },
    },
  );

  const forwardSignal = (sig) => {
    child.kill(sig);
  };
  process.on('SIGINT', () => forwardSignal('SIGINT'));
  process.on('SIGTERM', () => forwardSignal('SIGTERM'));

  child.on('exit', (code) => {
    process.exit(code ?? 1);
  });
}

main().catch((err) => {
  process.stderr.write(`[antigravity-tunnel] error: ${err.message}\n`);
  process.exit(1);
});
