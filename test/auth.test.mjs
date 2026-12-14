import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { chmod, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import {
  AuthService,
  buildOtpAuthUri,
  decodeBase32,
  encodeBase32,
  generateRecoveryCodes,
  generateTotpCode,
  generateTotpSecret,
  hashSecret,
  loadAuthConfig,
  saveAuthConfig,
  verifySecret,
  verifyTotpCode,
} from '../server/auth.mjs';
import { computeFormatBits, encodeQrMatrix, renderQrAscii } from '../server/qr.mjs';

describe('Base32 & TOTP (RFC 6238)', () => {
  it('round-trips arbitrary bytes via Base32', () => {
    const raw = randomBytes(20);
    const encoded = encodeBase32(raw);
    const decoded = decodeBase32(encoded);
    assert.deepEqual(decoded, raw);
  });

  it('matches official RFC 6238 SHA-1 test vector at t=59s', () => {
    // RFC 6238 Appendix B secret: ASCII "12345678901234567890" -> 8-digit TOTP at t=59 is 94287082
    const rfcSecret = encodeBase32(Buffer.from('12345678901234567890', 'ascii'));
    const code = generateTotpCode(rfcSecret, 59_000);
    assert.equal(code, '287082');
  });

  it('blocks TOTP code replay within the same or older time-step', () => {
    const secret = generateTotpSecret(20);
    const ts = 1_700_000_000_000;
    const code = generateTotpCode(secret, ts);

    const first = verifyTotpCode(secret, code, { timestampMs: ts, lastUsedStep: -1 });
    assert.equal(first.valid, true);
    assert.equal(typeof first.step, 'number');

    const replay = verifyTotpCode(secret, code, {
      timestampMs: ts,
      lastUsedStep: first.step,
    });
    assert.equal(replay.valid, false);

    // Next 30s step succeeds
    const nextTs = ts + 30_000;
    const nextCode = generateTotpCode(secret, nextTs);
    const second = verifyTotpCode(secret, nextCode, {
      timestampMs: nextTs,
      lastUsedStep: first.step,
    });
    assert.equal(second.valid, true);
  });
});

describe('AuthService two-stage login, recovery codes & file permissions', () => {
  it('enforces scrypt password + TOTP 2FA and burns recovery codes after single use', async () => {
    let clock = 1_750_000_000_000;
    const runtimeSecret = randomBytes(16).toString('hex');
    const totpSecret = generateTotpSecret(20);
    const recoveryCodes = generateRecoveryCodes(2);
    const config = {
      username: 'owner_test',
      passwordHash: await hashSecret(runtimeSecret),
      totpSecret,
      recoveryHashes: [
        await hashSecret(recoveryCodes[0]),
        await hashSecret(recoveryCodes[1]),
      ],
      lastUsedTotpStep: -1,
    };

    const auth = new AuthService(config, { now: () => clock });
    assert.equal(await verifySecret(runtimeSecret, config.passwordHash), true);
    assert.equal(await verifySecret('wrong', config.passwordHash), false);

    // Stage 1: wrong password fails
    const bad = await auth.beginLogin('owner_test', 'wrong-value', 'fp-1');
    assert.equal(bad.ok, false);

    // Stage 1: right password returns challenge (NOT a valid session!)
    const stage1 = await auth.beginLogin('owner_test', runtimeSecret, 'fp-1');
    assert.equal(stage1.ok, true);
    assert.equal(auth.validateSession(stage1.challengeToken, 'ua-1'), null);

    // Stage 2: wrong fingerprint burns the challenge
    const totp = generateTotpCode(totpSecret, clock);
    const badFp = await auth.completeTwoFactor(stage1.challengeToken, totp, 'fp-other', 'ua-1');
    assert.equal(badFp.ok, false);

    // Fresh login + valid TOTP succeeds
    const stage1b = await auth.beginLogin('owner_test', runtimeSecret, 'fp-1');
    const stage2 = await auth.completeTwoFactor(stage1b.challengeToken, totp, 'fp-1', 'ua-1');
    assert.equal(stage2.ok, true);
    assert.ok(auth.validateSession(stage2.sessionToken, 'ua-1'));
    assert.equal(auth.validateSession(stage2.sessionToken, 'ua-different'), null);

    // Recovery code works once, then fails on reuse
    const stage1c = await auth.beginLogin('owner_test', runtimeSecret, 'fp-1');
    const recOk = await auth.completeTwoFactor(
      stage1c.challengeToken,
      recoveryCodes[0],
      'fp-1',
      'ua-1',
    );
    assert.equal(recOk.ok, true);
    assert.equal(recOk.remainingRecoveryCodes, 1);

    const stage1d = await auth.beginLogin('owner_test', runtimeSecret, 'fp-1');
    const recReplay = await auth.completeTwoFactor(
      stage1d.challengeToken,
      recoveryCodes[0],
      'fp-1',
      'ua-1',
    );
    assert.equal(recReplay.ok, false);

    // Idle expiration works
    clock += 31 * 60 * 1000;
    assert.equal(auth.validateSession(stage2.sessionToken, 'ua-1'), null);
  });

  it('refuses to load auth.json with world/group-readable permissions', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'ag-bridge-auth-'));
    try {
      const authPath = join(dir, 'auth.json');
      await saveAuthConfig(authPath, {
        username: 'owner_test',
        passwordHash: await hashSecret(randomBytes(12).toString('hex')),
        totpSecret: generateTotpSecret(20),
        recoveryHashes: [],
        lastUsedTotpStep: -1,
      });

      const loaded = await loadAuthConfig(authPath);
      assert.equal(loaded.username, 'owner_test');

      await chmod(authPath, 0o644);
      await assert.rejects(() => loadAuthConfig(authPath), /permissions are too open/i);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('Local QR code encoder for Google Authenticator', () => {
  it('computes ISO 18004 format bits for ECC-L mask 0 (0x77c4) and encodes otpauth URI', () => {
    assert.equal(computeFormatBits(0b01, 0), 0x77c4);

    const uri = buildOtpAuthUri({
      issuer: 'Antigravity',
      accountName: 'arseny',
      secret: generateTotpSecret(20),
    });
    const matrix = encodeQrMatrix(uri);
    assert.ok(matrix.length >= 37 && matrix.length <= 41);
    // Top-left 7x7 finder outer corners are dark (1)
    assert.equal(matrix[0][0], 1);
    assert.equal(matrix[0][6], 1);
    assert.equal(matrix[6][0], 1);
    assert.equal(matrix[3][3], 1);
    // Dark module at (size - 8, 8)
    assert.equal(matrix[matrix.length - 8][8], 1);

    const ascii = renderQrAscii(uri);
    assert.ok(ascii.includes('█') && ascii.includes(' '));
  });
});
