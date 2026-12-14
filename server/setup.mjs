/**
 * Interactive local credential & Google Authenticator 2FA setup wizard.
 * Run ONLY on the local PC terminal (`npm run setup`).
 * Never writes secrets inside the git repository.
 */

import { homedir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { Writable } from 'node:stream';
import {
  buildOtpAuthUri,
  generateRecoveryCodes,
  generateTotpSecret,
  hashSecret,
  saveAuthConfig,
  verifyTotpCode,
} from './auth.mjs';
import { renderQrAscii } from './qr.mjs';

const DEFAULT_AUTH_PATH = join(homedir(), '.config', 'antigravity-bridge', 'auth.json');
const MIN_PASSWORD_LENGTH = 12;

function createMutedOutput() {
  return new Writable({
    write(_chunk, _encoding, callback) {
      callback();
    },
  });
}

async function promptText(question) {
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  try {
    return (await rl.question(question)).trim();
  } finally {
    rl.close();
  }
}

async function promptSecret(question) {
  process.stdout.write(question);
  const rl = createInterface({
    input: process.stdin,
    output: createMutedOutput(),
    terminal: Boolean(process.stdin.isTTY),
  });
  try {
    const value = await rl.question('');
    process.stdout.write('\n');
    return value;
  } finally {
    rl.close();
  }
}

function validatePasswordStrength(password) {
  if (password.length < MIN_PASSWORD_LENGTH) {
    return `Пароль должен быть не короче ${MIN_PASSWORD_LENGTH} символов.`;
  }
  const hasLower = /[a-z]/.test(password);
  const hasUpper = /[A-Z]/.test(password);
  const hasDigit = /\d/.test(password);
  const hasSymbol = /[^a-zA-Z0-9]/.test(password);
  const score = [hasLower, hasUpper, hasDigit, hasSymbol].filter(Boolean).length;
  if (score < 3) {
    return 'Используйте минимум 3 категории символов: строчные, заглавные, цифры, спецсимволы.';
  }
  return null;
}

async function readValidUsername() {
  while (true) {
    const username = await promptText('Логин (например, arseny): ');
    if (/^[a-zA-Z0-9._-]{3,32}$/.test(username)) {
      return username;
    }
    process.stdout.write('Логин должен быть 3–32 символа (латиница, цифры, . _ -).\n');
  }
}

async function readValidPassword() {
  while (true) {
    const first = await promptSecret(`Пароль (мин. ${MIN_PASSWORD_LENGTH} символов): `);
    const err = validatePasswordStrength(first);
    if (err) {
      process.stdout.write(`${err}\n`);
      continue;
    }
    const second = await promptSecret('Повторите пароль: ');
    if (first !== second) {
      process.stdout.write('Пароли не совпадают. Попробуйте ещё раз.\n');
      continue;
    }
    return first;
  }
}

async function verifyAuthenticatorEnrollment(totpSecret) {
  while (true) {
    const code = await promptText('Введите 6-значный код из Google Authenticator: ');
    const check = verifyTotpCode(totpSecret, code);
    if (check.valid) {
      return check.step;
    }
    process.stdout.write('Код не подошёл. Проверьте время на телефоне и введите новый код.\n');
  }
}

async function main() {
  const authPath = process.env.BRIDGE_AUTH_FILE || DEFAULT_AUTH_PATH;

  process.stdout.write('\n=== Настройка Antigravity Bridge (Логин + Пароль + Google Authenticator) ===\n\n');

  const username = await readValidUsername();
  const password = await readValidPassword();
  const totpSecret = generateTotpSecret(20);
  const otpUri = buildOtpAuthUri({
    issuer: 'Antigravity',
    accountName: username,
    secret: totpSecret,
  });

  process.stdout.write('\nОтсканируйте QR-код в приложении Google Authenticator:\n\n');
  process.stdout.write(`${renderQrAscii(otpUri)}\n\n`);
  process.stdout.write(`Или введите ключ вручную (тип: по времени / TOTP):\n  ${totpSecret}\n\n`);

  const verifiedStep = await verifyAuthenticatorEnrollment(totpSecret);

  process.stdout.write('\nГенерация хэшей пароля и резервных кодов...\n');
  const passwordHash = await hashSecret(password);
  const recoveryCodes = generateRecoveryCodes(8);
  const recoveryHashes = [];
  for (const rc of recoveryCodes) {
    recoveryHashes.push(await hashSecret(rc));
  }

  await saveAuthConfig(authPath, {
    username,
    passwordHash,
    totpSecret,
    recoveryHashes,
    lastUsedTotpStep: verifiedStep,
  });

  process.stdout.write(`\n✅ Конфигурация сохранена (права 0600): ${authPath}\n`);
  process.stdout.write('\n⚠️  Сохраните эти 8 одноразовых резервных кодов в надёжном месте (больше не покажутся):\n\n');
  for (const rc of recoveryCodes) {
    process.stdout.write(`  ${rc}\n`);
  }
  process.stdout.write('\nГотово! Теперь перезапустите Antigravity 2 (или sidecar) и включите Tailscale Serve.\n');
}

main().catch((err) => {
  process.stderr.write(`Ошибка настройки: ${err.message}\n`);
  process.exit(1);
});
