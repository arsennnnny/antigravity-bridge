/**
 * Cross-platform Antigravity 2 sidecar installer (Windows, Linux, macOS).
 * Registers ~/.gemini/config/sidecars/antigravity-bridge/sidecar.json
 * and enables it inside ~/.gemini/config/config.json without overwriting user settings.
 */

import { chmod, mkdir, readFile, rename, writeFile } from 'node:fs/promises';
import { randomBytes } from 'node:crypto';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const SIDECAR_ID = 'antigravity-bridge';
const DEFAULT_PORT = '8787';
const DEFAULT_ORIGIN = 'https://arsennnnny.github.io';
const DEFAULT_PROJECT_ID = 'outside-of-project';

function parseOriginArg(raw) {
  const value = String(raw || DEFAULT_ORIGIN).trim();
  const parsed = new URL(value);
  if (parsed.protocol !== 'https:') {
    throw new Error('BRIDGE_ALLOWED_ORIGINS must use https://');
  }
  return parsed.origin;
}

function parsePortArg(raw) {
  const num = Number(raw || DEFAULT_PORT);
  if (!Number.isInteger(num) || num < 1024 || num > 65535) {
    throw new Error(`Invalid port: ${raw}`);
  }
  return String(num);
}

async function atomicWriteJson(filePath, data, mode = 0o600) {
  const dir = dirname(filePath);
  await mkdir(dir, { recursive: true });
  const tmpPath = join(dir, `.tmp.${randomBytes(6).toString('hex')}.json`);
  const content = `${JSON.stringify(data, null, 2)}\n`;
  await writeFile(tmpPath, content, { encoding: 'utf8', mode });
  if (process.platform !== 'win32') {
    await chmod(tmpPath, mode);
  }
  await rename(tmpPath, filePath);
}

async function readExistingJson(filePath) {
  try {
    const raw = await readFile(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch (err) {
    if (err?.code === 'ENOENT') {
      return {};
    }
    throw err;
  }
}

async function main() {
  const currentDir = dirname(fileURLToPath(import.meta.url));
  const serverEntry = resolve(currentDir, 'index.mjs');
  const nodeBin = process.execPath;

  const allowedOrigin = parseOriginArg(process.env.BRIDGE_ALLOWED_ORIGINS);
  const port = parsePortArg(process.env.BRIDGE_PORT);
  const projectId = process.env.BRIDGE_PROJECT_ID || DEFAULT_PROJECT_ID;

  const geminiConfigDir = join(homedir(), '.gemini', 'config');
  const sidecarDir = join(geminiConfigDir, 'sidecars', SIDECAR_ID);
  const sidecarPath = join(sidecarDir, 'sidecar.json');
  const mainConfigPath = join(geminiConfigDir, 'config.json');

  const sidecarSpec = {
    display_name: 'Antigravity Bridge',
    description:
      'Hardened local HTTP bridge on 127.0.0.1 with scrypt password and Google Authenticator 2FA',
    command: nodeBin,
    args: [serverEntry],
    restart_policy: 'always',
    env: {
      BRIDGE_PORT: port,
      BRIDGE_ALLOWED_ORIGINS: allowedOrigin,
      BRIDGE_TRUST_PROXY: '1',
    },
  };

  await atomicWriteJson(sidecarPath, sidecarSpec, 0o644);

  const mainConfig = await readExistingJson(mainConfigPath);
  if (!mainConfig.sidecars || typeof mainConfig.sidecars !== 'object') {
    mainConfig.sidecars = {};
  }
  mainConfig.sidecars[SIDECAR_ID] = {
    ...(mainConfig.sidecars[SIDECAR_ID] || {}),
    enabled: true,
    projectId,
  };

  await atomicWriteJson(mainConfigPath, mainConfig, 0o600);

  process.stdout.write(`✅ Sidecar registered: ${sidecarPath}\n`);
  process.stdout.write(`✅ Enabled in config:  ${mainConfigPath}\n`);
  process.stdout.write(`   Node runtime:       ${nodeBin}\n`);
  process.stdout.write(`   Allowed origin:     ${allowedOrigin}\n`);
  process.stdout.write(`   Local bind:         http://127.0.0.1:${port}\n`);
  process.stdout.write('\nПерезапустите Antigravity 2, чтобы sidecar-мост запустился автоматически.\n');
}

main().catch((err) => {
  process.stderr.write(`Ошибка регистрации sidecar: ${err.message}\n`);
  process.exit(1);
});
