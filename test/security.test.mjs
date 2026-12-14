import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { after, before, describe, it } from 'node:test';
import { createBridgeServer } from '../server/app.mjs';
import {
  AuthService,
  generateTotpCode,
  generateTotpSecret,
  hashSecret,
} from '../server/auth.mjs';
import { RateLimiter } from '../server/rate-limit.mjs';

const ALLOWED_ORIGIN = 'https://arsennnnny.github.io';
const SAMPLE_UUID = '3de7e98a-433d-482f-b647-06d49fae3343';

describe('Bridge HTTP end-to-end security controls', () => {
  let server;
  let baseUrl;
  let runtimePassword;
  let totpSecret;
  let clock = 1_760_000_000_000;

  before(async () => {
    runtimePassword = randomBytes(16).toString('hex');
    totpSecret = generateTotpSecret(20);

    const authService = new AuthService(
      {
        username: 'arseny',
        passwordHash: await hashSecret(runtimePassword),
        totpSecret,
        recoveryHashes: [],
        lastUsedTotpStep: -1,
      },
      { now: () => clock },
    );

    const rateLimiter = new RateLimiter({
      authMaxFailures: 3,
      now: () => clock,
    });

    const mockAntigravity = {
      hasConversationService: () => true,
      listConversations: async () => [{ id: SAMPLE_UUID, annotations: { title: 'Test' } }],
      getConversation: async (id) => ({ conversation: { id }, messages: [] }),
      createConversation: async ({ prompt, title }) => ({
        id: SAMPLE_UUID,
        annotations: { title },
        state: { summary: prompt, runState: 'RUN_STATE_RUNNING' },
      }),
      sendMessage: async (id) => ({ sent: true, conversationId: id }),
      updateConversation: async (id, annotations) => ({ id, annotations }),
      deleteConversation: async (id) => ({ archived: true, id }),
    };

    server = createBridgeServer({
      authService,
      rateLimiter,
      antigravity: mockAntigravity,
      allowedOrigins: ALLOWED_ORIGIN,
    });

    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const addr = server.address();
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it('rejects unauthenticated access and emits hardened security headers', async () => {
    const res = await fetch(`${baseUrl}/api/conversations`);
    assert.equal(res.status, 401);
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
    assert.ok(res.headers.get('content-security-policy')?.includes("default-src 'none'"));
  });

  it('blocks spoofed CORS origins and permits allowlisted Origin with PNA preflight', async () => {
    const evil = await fetch(`${baseUrl}/api/health`, {
      headers: { Origin: 'https://attacker.invalid' },
    });
    assert.equal(evil.status, 403);
    assert.equal(evil.headers.get('access-control-allow-origin'), null);

    const preflight = await fetch(`${baseUrl}/api/conversations`, {
      method: 'OPTIONS',
      headers: {
        Origin: ALLOWED_ORIGIN,
        'Access-Control-Request-Private-Network': 'true',
      },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get('access-control-allow-origin'), ALLOWED_ORIGIN);
    assert.equal(preflight.headers.get('access-control-allow-private-network'), 'true');
  });

  it('enforces Content-Type and rejects oversized payloads', async () => {
    const badType = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'text/plain' },
      body: '{}',
    });
    assert.equal(badType.status, 415);

    const huge = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'a', password: 'x'.repeat(6000) }),
    });
    assert.equal(huge.status, 413);
  });

  it('requires full 2FA flow, prevents TOTP replay, blocks bad UUIDs, and revokes on logout', async () => {
    const ua = 'MobileTestBrowser/1.0';

    // Step 1: password login
    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
      body: JSON.stringify({ username: 'arseny', password: runtimePassword }),
    });
    assert.equal(loginRes.status, 200);
    const loginData = await loginRes.json();
    assert.equal(loginData.step, 'totp_required');

    // Stage 1 token must NOT unlock API
    const bypassAttempt = await fetch(`${baseUrl}/api/conversations`, {
      headers: { Authorization: `Bearer ${loginData.challengeToken}`, 'User-Agent': ua },
    });
    assert.equal(bypassAttempt.status, 401);

    // Step 2: valid Google Authenticator code
    const code = generateTotpCode(totpSecret, clock);
    const verifyRes = await fetch(`${baseUrl}/api/auth/verify-2fa`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
      body: JSON.stringify({ challengeToken: loginData.challengeToken, code }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.equal(verifyData.authenticated, true);

    // Authenticated API calls work
    const listRes = await fetch(`${baseUrl}/api/conversations`, {
      headers: { Authorization: `Bearer ${verifyData.sessionToken}`, 'User-Agent': ua },
    });
    assert.equal(listRes.status, 200);

    // Session token bound to User-Agent
    const stolenUa = await fetch(`${baseUrl}/api/conversations`, {
      headers: {
        Authorization: `Bearer ${verifyData.sessionToken}`,
        'User-Agent': 'OtherAttackerUA/9.0',
      },
    });
    assert.equal(stolenUa.status, 401);

    // Invalid UUID / traversal blocked
    const traversal = await fetch(`${baseUrl}/api/conversations/..%2F..%2Fetc%2Fpasswd`, {
      headers: { Authorization: `Bearer ${verifyData.sessionToken}`, 'User-Agent': ua },
    });
    assert.equal(traversal.status, 400);

    // TOTP replay on a new login is blocked
    const login2 = await (
      await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
        body: JSON.stringify({ username: 'arseny', password: runtimePassword }),
      })
    ).json();
    const replay = await fetch(`${baseUrl}/api/auth/verify-2fa`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
      body: JSON.stringify({ challengeToken: login2.challengeToken, code }),
    });
    assert.equal(replay.status, 401);

    // Logout immediately invalidates session
    const logoutRes = await fetch(`${baseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${verifyData.sessionToken}`,
        'Content-Type': 'application/json',
        'User-Agent': ua,
      },
      body: '{}',
    });
    assert.equal(logoutRes.status, 200);

    const afterLogout = await fetch(`${baseUrl}/api/conversations`, {
      headers: { Authorization: `Bearer ${verifyData.sessionToken}`, 'User-Agent': ua },
    });
    assert.equal(afterLogout.status, 401);
  });

  it('locks out brute-force password attempts with 429 Retry-After', async () => {
    // Advance clock past previous test's rate-limit window
    clock += 20 * 60 * 1000;

    for (let i = 0; i < 3; i += 1) {
      const r = await fetch(`${baseUrl}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: 'arseny', password: 'incorrect-attempt' }),
      });
      assert.equal(r.status, 401);
    }

    const locked = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: 'arseny', password: runtimePassword }),
    });
    assert.equal(locked.status, 429);
    assert.ok(Number(locked.headers.get('retry-after')) > 0);
  });

  it('supports remembered trusted device login with token rotation and revokes on logout-all', async () => {
    clock += 20 * 60 * 1000;
    const ua = 'iPhoneSafari/18.0';

    const loginRes = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
      body: JSON.stringify({ username: 'arseny', password: runtimePassword }),
    });
    const loginData = await loginRes.json();

    const code = generateTotpCode(totpSecret, clock);
    const verifyRes = await fetch(`${baseUrl}/api/auth/verify-2fa`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
      body: JSON.stringify({
        challengeToken: loginData.challengeToken,
        code,
        rememberDevice: true,
      }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.ok(verifyData.deviceToken && verifyData.deviceToken.length >= 32);

    // Different User-Agent cannot use device token
    const badUa = await fetch(`${baseUrl}/api/auth/device-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'EvilUA/1.0' },
      body: JSON.stringify({ deviceToken: verifyData.deviceToken }),
    });
    assert.equal(badUa.status, 401);

    // Same User-Agent logs in and receives rotated device token
    const autoRes = await fetch(`${baseUrl}/api/auth/device-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
      body: JSON.stringify({ deviceToken: verifyData.deviceToken }),
    });
    assert.equal(autoRes.status, 200);
    const autoData = await autoRes.json();
    assert.notEqual(autoData.deviceToken, verifyData.deviceToken);

    // Old pre-rotation device token is rejected
    const replayOld = await fetch(`${baseUrl}/api/auth/device-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
      body: JSON.stringify({ deviceToken: verifyData.deviceToken }),
    });
    assert.equal(replayOld.status, 401);

    // logout-all revokes all trusted devices too
    const logoutAll = await fetch(`${baseUrl}/api/auth/logout-all`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${autoData.sessionToken}`,
        'Content-Type': 'application/json',
        'User-Agent': ua,
      },
      body: '{}',
    });
    assert.equal(logoutAll.status, 200);

    const afterRevoke = await fetch(`${baseUrl}/api/auth/device-login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': ua },
      body: JSON.stringify({ deviceToken: autoData.deviceToken }),
    });
    assert.equal(afterRevoke.status, 401);
  });

  it('frontend docs/ files contain zero dangerous DOM sinks, external scripts, or API caching', async () => {
    const docsDir = join(import.meta.dirname, '..', 'docs');
    for (const file of ['index.html', 'app.js', 'markdown.js', 'sw.js']) {
      const src = await readFile(join(docsDir, file), 'utf8');
      assert.equal(/\.innerHTML\b/.test(src), false, `${file} must not use .innerHTML`);
      assert.equal(/\.outerHTML\b/.test(src), false, `${file} must not use .outerHTML`);
      assert.equal(/document\.write\s*\(/.test(src), false, `${file} must not use document.write`);
      assert.equal(/\beval\s*\(/.test(src), false, `${file} must not use eval`);
      assert.equal(/\bnew\s+Function\s*\(/.test(src), false, `${file} must not use Function`);
      assert.equal(/<script[^>]+src=["']https?:\/\//i.test(src), false, `${file} has external script`);
    }
    const swSrc = await readFile(join(docsDir, 'sw.js'), 'utf8');
    assert.ok(
      swSrc.includes('url.origin !== self.location.origin'),
      'sw.js must skip cross-origin API requests',
    );
  });
});
