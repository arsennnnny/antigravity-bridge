/**
 * Zero-dependency authentication engine:
 * - Password hashing via Node native scrypt (memory-hard KDF)
 * - RFC 6238 TOTP (Google Authenticator compatible) with replay protection
 * - Single-use scrypt-hashed recovery codes
 * - Two-stage login challenges (password -> TOTP)
 * - Opaque 256-bit hashed sessions with idle & absolute expiration
 */

import {
  createHash,
  createHmac,
  randomBytes,
  randomInt,
  scrypt,
  timingSafeEqual,
} from 'node:crypto';
import { chmod, mkdir, readFile, rename, stat, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const SCRYPT_PARAMS = Object.freeze({
  N: 65536,
  r: 8,
  p: 1,
  keylen: 64,
  maxmem: 128 * 1024 * 1024,
});

const TOTP_STEP_SECONDS = 30;
const TOTP_DIGITS = 6;
const TOTP_WINDOW = 1;

const CHALLENGE_TTL_MS = 2 * 60 * 1000;
const CHALLENGE_MAX_ATTEMPTS = 3;
const SESSION_IDLE_TTL_MS = 30 * 60 * 1000;
const SESSION_ABSOLUTE_TTL_MS = 8 * 60 * 60 * 1000;
const TRUSTED_DEVICE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_ACTIVE_SESSIONS = 5;
const MAX_ACTIVE_CHALLENGES = 100;
const MAX_TRUSTED_DEVICES = 5;

export function sha256Hex(value) {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

export function constantTimeEqualString(a, b) {
  const hashA = createHash('sha256').update(String(a), 'utf8').digest();
  const hashB = createHash('sha256').update(String(b), 'utf8').digest();
  return timingSafeEqual(hashA, hashB);
}

export function encodeBase32(buffer) {
  let bits = 0;
  let value = 0;
  let output = '';

  for (const byte of buffer) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }

  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }

  return output;
}

export function decodeBase32(input) {
  const cleaned = String(input).toUpperCase().replaceAll(/[\s=-]/g, '');
  if (cleaned.length === 0) {
    throw new Error('Empty Base32 secret');
  }

  let bits = 0;
  let value = 0;
  const bytes = [];

  for (const ch of cleaned) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) {
      throw new Error('Invalid Base32 character');
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      bytes.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }

  return Buffer.from(bytes);
}

export function generateTotpSecret(byteLength = 20) {
  return encodeBase32(randomBytes(byteLength));
}

export function buildOtpAuthUri({ issuer, accountName, secret }) {
  const safeIssuer = encodeURIComponent(issuer);
  const safeAccount = encodeURIComponent(accountName);
  return `otpauth://totp/${safeIssuer}:${safeAccount}?secret=${secret}&issuer=${safeIssuer}`;
}

export function generateTotpCode(secretBase32, timestampMs = Date.now()) {
  const step = Math.floor(timestampMs / 1000 / TOTP_STEP_SECONDS);
  return computeHotp(decodeBase32(secretBase32), step);
}

function computeHotp(secretBytes, counter) {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter));

  // RFC 6238 / Google Authenticator standard specifies HMAC-SHA1 for TOTP.
  const digest = createHmac('sha1', secretBytes).update(counterBuf).digest();
  const offset = digest[digest.length - 1] & 0x0f;
  const binary =
    ((digest[offset] & 0x7f) << 24) |
    ((digest[offset + 1] & 0xff) << 16) |
    ((digest[offset + 2] & 0xff) << 8) |
    (digest[offset + 3] & 0xff);

  const modulo = 10 ** TOTP_DIGITS;
  return String(binary % modulo).padStart(TOTP_DIGITS, '0');
}

export function verifyTotpCode(secretBase32, code, options = {}) {
  const normalized = String(code ?? '').replaceAll(/\s+/g, '');
  if (!/^\d{6}$/.test(normalized)) {
    return { valid: false, step: null };
  }

  const timestampMs = options.timestampMs ?? Date.now();
  const lastUsedStep = options.lastUsedStep ?? -1;
  const currentStep = Math.floor(timestampMs / 1000 / TOTP_STEP_SECONDS);
  const secretBytes = decodeBase32(secretBase32);

  let matchedStep = null;
  for (let delta = -TOTP_WINDOW; delta <= TOTP_WINDOW; delta += 1) {
    const candidateStep = currentStep + delta;
    if (candidateStep < 0) {
      continue;
    }
    const expected = computeHotp(secretBytes, candidateStep);
    if (constantTimeEqualString(normalized, expected) && matchedStep === null) {
      matchedStep = candidateStep;
    }
  }

  if (matchedStep === null || matchedStep <= lastUsedStep) {
    return { valid: false, step: null };
  }

  return { valid: true, step: matchedStep };
}

function scryptAsync(secret, salt, params) {
  return new Promise((resolve, reject) => {
    scrypt(
      secret,
      salt,
      params.keylen,
      { N: params.N, r: params.r, p: params.p, maxmem: params.maxmem },
      (err, derivedKey) => {
        if (err) {
          reject(err);
        } else {
          resolve(derivedKey);
        }
      },
    );
  });
}

export async function hashSecret(secret) {
  const salt = randomBytes(32);
  const derived = await scryptAsync(String(secret), salt, SCRYPT_PARAMS);
  return {
    algorithm: 'scrypt',
    N: SCRYPT_PARAMS.N,
    r: SCRYPT_PARAMS.r,
    p: SCRYPT_PARAMS.p,
    salt: salt.toString('hex'),
    hash: derived.toString('hex'),
  };
}

export async function verifySecret(secret, stored) {
  if (!stored || stored.algorithm !== 'scrypt' || !stored.salt || !stored.hash) {
    return false;
  }
  const salt = Buffer.from(stored.salt, 'hex');
  const expected = Buffer.from(stored.hash, 'hex');
  const params = {
    N: Number(stored.N) || SCRYPT_PARAMS.N,
    r: Number(stored.r) || SCRYPT_PARAMS.r,
    p: Number(stored.p) || SCRYPT_PARAMS.p,
    keylen: expected.length,
    maxmem: SCRYPT_PARAMS.maxmem,
  };
  const derived = await scryptAsync(String(secret), salt, params);
  if (derived.length !== expected.length) {
    return false;
  }
  return timingSafeEqual(derived, expected);
}

export function generateRecoveryCodes(count = 8) {
  const codes = [];
  for (let i = 0; i < count; i += 1) {
    const groups = [];
    for (let g = 0; g < 4; g += 1) {
      let part = '';
      for (let c = 0; c < 4; c += 1) {
        part += RECOVERY_ALPHABET[randomInt(RECOVERY_ALPHABET.length)];
      }
      groups.push(part);
    }
    codes.push(groups.join('-'));
  }
  return codes;
}

export async function saveAuthConfig(filePath, config) {
  const dir = dirname(filePath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  try {
    await chmod(dir, 0o700);
  } catch {
    // Best-effort on non-POSIX filesystems
  }

  const tempPath = join(dir, `.auth.${randomBytes(8).toString('hex')}.tmp`);
  const payload = `${JSON.stringify(config, null, 2)}\n`;
  await writeFile(tempPath, payload, { mode: 0o600, encoding: 'utf8' });
  await chmod(tempPath, 0o600);
  await rename(tempPath, filePath);
}

export async function loadAuthConfig(filePath) {
  const fileStat = await stat(filePath);
  // Enforce owner-only permissions on POSIX
  if (process.platform !== 'win32' && (fileStat.mode & 0o077) !== 0) {
    throw new Error(
      `Refusing to load ${filePath}: permissions are too open (expected 0600)`,
    );
  }

  const raw = await readFile(filePath, 'utf8');
  const parsed = JSON.parse(raw);

  if (
    typeof parsed.username !== 'string' ||
    parsed.username.length === 0 ||
    !parsed.passwordHash ||
    typeof parsed.totpSecret !== 'string' ||
    parsed.totpSecret.length < 16
  ) {
    throw new Error('Invalid auth configuration structure');
  }

  return {
    username: parsed.username,
    passwordHash: parsed.passwordHash,
    totpSecret: parsed.totpSecret,
    recoveryHashes: Array.isArray(parsed.recoveryHashes) ? parsed.recoveryHashes : [],
    trustedDevices: Array.isArray(parsed.trustedDevices) ? parsed.trustedDevices : [],
    lastUsedTotpStep: Number.isInteger(parsed.lastUsedTotpStep)
      ? parsed.lastUsedTotpStep
      : -1,
  };
}

export class AuthService {
  constructor(config, options = {}) {
    this.config = config;
    this.configPath = options.configPath ?? null;
    this.now = options.now ?? (() => Date.now());
    this.challengeTtlMs = options.challengeTtlMs ?? CHALLENGE_TTL_MS;
    this.sessionIdleTtlMs = options.sessionIdleTtlMs ?? SESSION_IDLE_TTL_MS;
    this.sessionAbsoluteTtlMs = options.sessionAbsoluteTtlMs ?? SESSION_ABSOLUTE_TTL_MS;
    this.trustedDeviceTtlMs = options.trustedDeviceTtlMs ?? TRUSTED_DEVICE_TTL_MS;
    if (!Array.isArray(this.config.trustedDevices)) {
      this.config.trustedDevices = [];
    }

    this.challenges = new Map();
    this.sessions = new Map();
    this.dummyHashPromise = null;
  }

  async #getDummyHash() {
    this.dummyHashPromise ??= hashSecret(randomBytes(32).toString('hex'));
    return this.dummyHashPromise;
  }

  #cleanupExpired(current) {
    for (const [key, ch] of this.challenges.entries()) {
      if (ch.expiresAt <= current) {
        this.challenges.delete(key);
      }
    }
    for (const [key, sess] of this.sessions.entries()) {
      if (sess.absoluteExpiresAt <= current || sess.idleExpiresAt <= current) {
        this.sessions.delete(key);
      }
    }
  }

  async #persistConfig() {
    if (!this.configPath) {
      return;
    }
    await saveAuthConfig(this.configPath, this.config);
  }

  async beginLogin(username, password, challengeFingerprint) {
    const current = this.now();
    this.#cleanupExpired(current);

    if (typeof username !== 'string' || typeof password !== 'string') {
      return { ok: false };
    }

    const normalizedUser = username.trim();
    const userMatches = constantTimeEqualString(normalizedUser, this.config.username);

    // Always run scrypt even on unknown username to resist timing side-channels
    const targetHash = userMatches
      ? this.config.passwordHash
      : await this.#getDummyHash();
    const passwordMatches = await verifySecret(password, targetHash);

    if (!userMatches || !passwordMatches) {
      return { ok: false };
    }

    if (this.challenges.size >= MAX_ACTIVE_CHALLENGES) {
      const oldest = this.challenges.keys().next().value;
      if (oldest !== undefined) {
        this.challenges.delete(oldest);
      }
    }

    const challengeToken = randomBytes(32).toString('base64url');
    const challengeHash = sha256Hex(challengeToken);
    this.challenges.set(challengeHash, {
      username: this.config.username,
      fingerprint: String(challengeFingerprint),
      attempts: 0,
      expiresAt: current + this.challengeTtlMs,
    });

    return {
      ok: true,
      challengeToken,
      expiresInSeconds: Math.floor(this.challengeTtlMs / 1000),
    };
  }

  async #tryRecoveryCode(code) {
    const normalized = String(code ?? '').trim().toUpperCase();
    if (!/^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/.test(normalized)) {
      return false;
    }

    for (let i = 0; i < this.config.recoveryHashes.length; i += 1) {
      const matched = await verifySecret(normalized, this.config.recoveryHashes[i]);
      if (matched) {
        this.config.recoveryHashes.splice(i, 1);
        await this.#persistConfig();
        return true;
      }
    }
    return false;
  }

  #issueSession(username, sessionFingerprint, current) {
    if (this.sessions.size >= MAX_ACTIVE_SESSIONS) {
      const oldest = this.sessions.keys().next().value;
      if (oldest !== undefined) {
        this.sessions.delete(oldest);
      }
    }

    const sessionToken = randomBytes(32).toString('base64url');
    const sessionHash = sha256Hex(sessionToken);
    this.sessions.set(sessionHash, {
      username,
      fingerprint: String(sessionFingerprint),
      createdAt: current,
      idleExpiresAt: current + this.sessionIdleTtlMs,
      absoluteExpiresAt: current + this.sessionAbsoluteTtlMs,
    });
    return sessionToken;
  }

  #pruneTrustedDevices(current) {
    this.config.trustedDevices = this.config.trustedDevices.filter(
      (d) => d && typeof d.tokenHash === 'string' && Number(d.expiresAt) > current,
    );
  }

  async completeTwoFactor(
    challengeToken,
    code,
    challengeFingerprint,
    sessionFingerprint,
    options = {},
  ) {
    const current = this.now();
    this.#cleanupExpired(current);

    if (typeof challengeToken !== 'string' || challengeToken.length < 32) {
      return { ok: false, reason: 'invalid_challenge' };
    }

    const challengeHash = sha256Hex(challengeToken);
    const challenge = this.challenges.get(challengeHash);
    if (!challenge || challenge.expiresAt <= current) {
      this.challenges.delete(challengeHash);
      return { ok: false, reason: 'expired_challenge' };
    }

    if (!constantTimeEqualString(challenge.fingerprint, String(challengeFingerprint))) {
      this.challenges.delete(challengeHash);
      return { ok: false, reason: 'fingerprint_mismatch' };
    }

    challenge.attempts += 1;
    const totpResult = verifyTotpCode(this.config.totpSecret, code, {
      timestampMs: current,
      lastUsedStep: this.config.lastUsedTotpStep,
    });

    let authenticated = false;
    let shouldPersist = false;
    if (totpResult.valid) {
      this.config.lastUsedTotpStep = totpResult.step;
      shouldPersist = true;
      authenticated = true;
    } else if (await this.#tryRecoveryCode(code)) {
      authenticated = true;
    }

    if (!authenticated) {
      if (challenge.attempts >= CHALLENGE_MAX_ATTEMPTS) {
        this.challenges.delete(challengeHash);
      }
      return { ok: false, reason: 'invalid_code' };
    }

    // Single-use challenge burned immediately upon success
    this.challenges.delete(challengeHash);

    let deviceToken = null;
    if (options.rememberDevice === true) {
      this.#pruneTrustedDevices(current);
      while (this.config.trustedDevices.length >= MAX_TRUSTED_DEVICES) {
        this.config.trustedDevices.shift();
      }
      deviceToken = randomBytes(32).toString('base64url');
      this.config.trustedDevices.push({
        tokenHash: sha256Hex(deviceToken),
        fingerprint: String(sessionFingerprint),
        createdAt: current,
        lastUsedAt: current,
        expiresAt: current + this.trustedDeviceTtlMs,
      });
      shouldPersist = true;
    }

    if (shouldPersist) {
      await this.#persistConfig();
    }

    const sessionToken = this.#issueSession(
      challenge.username,
      sessionFingerprint,
      current,
    );

    const response = {
      ok: true,
      sessionToken,
      username: challenge.username,
      expiresInSeconds: Math.floor(this.sessionIdleTtlMs / 1000),
      remainingRecoveryCodes: this.config.recoveryHashes.length,
    };
    if (deviceToken !== null) {
      response.deviceToken = deviceToken;
    }
    return response;
  }

  async loginWithTrustedDevice(deviceToken, sessionFingerprint) {
    const current = this.now();
    this.#cleanupExpired(current);
    this.#pruneTrustedDevices(current);

    if (typeof deviceToken !== 'string' || deviceToken.length < 32) {
      return { ok: false };
    }

    const incomingHash = sha256Hex(deviceToken);
    const matched = this.config.trustedDevices.find(
      (entry) =>
        constantTimeEqualString(entry.tokenHash, incomingHash) &&
        constantTimeEqualString(entry.fingerprint, String(sessionFingerprint)),
    );

    if (!matched) {
      return { ok: false };
    }

    // Rotate device token on every auto-login to mitigate token replay
    const nextDeviceToken = randomBytes(32).toString('base64url');
    matched.tokenHash = sha256Hex(nextDeviceToken);
    matched.lastUsedAt = current;
    matched.expiresAt = current + this.trustedDeviceTtlMs;
    await this.#persistConfig();

    const sessionToken = this.#issueSession(
      this.config.username,
      sessionFingerprint,
      current,
    );

    return {
      ok: true,
      sessionToken,
      deviceToken: nextDeviceToken,
      username: this.config.username,
      expiresInSeconds: Math.floor(this.sessionIdleTtlMs / 1000),
    };
  }

  validateSession(sessionToken, sessionFingerprint) {
    const current = this.now();
    this.#cleanupExpired(current);

    if (typeof sessionToken !== 'string' || sessionToken.length < 32) {
      return null;
    }

    const sessionHash = sha256Hex(sessionToken);
    const session = this.sessions.get(sessionHash);
    if (!session) {
      return null;
    }

    if (!constantTimeEqualString(session.fingerprint, String(sessionFingerprint))) {
      return null;
    }

    // Extend sliding idle window without exceeding absolute lifetime
    session.idleExpiresAt = Math.min(
      current + this.sessionIdleTtlMs,
      session.absoluteExpiresAt,
    );

    return {
      username: session.username,
      sessionHash,
      expiresAt: session.idleExpiresAt,
    };
  }

  revokeSession(sessionToken) {
    if (typeof sessionToken !== 'string' || sessionToken.length < 32) {
      return false;
    }
    return this.sessions.delete(sha256Hex(sessionToken));
  }

  async revokeTrustedDevice(deviceToken) {
    if (typeof deviceToken !== 'string' || deviceToken.length < 32) {
      return false;
    }
    const incomingHash = sha256Hex(deviceToken);
    const before = this.config.trustedDevices.length;
    this.config.trustedDevices = this.config.trustedDevices.filter(
      (entry) => !constantTimeEqualString(entry.tokenHash, incomingHash),
    );
    if (this.config.trustedDevices.length !== before) {
      await this.#persistConfig();
      return true;
    }
    return false;
  }

  async revokeAllSessions() {
    const count = this.sessions.size;
    this.sessions.clear();
    if (this.config.trustedDevices.length > 0) {
      this.config.trustedDevices = [];
      await this.#persistConfig();
    }
    return count;
  }
}
