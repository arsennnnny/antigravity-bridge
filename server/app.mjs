/**
 * Hardened HTTP API router for Antigravity Bridge.
 * Zero dependencies. Enforces strict CORS/PNA, security headers,
 * Content-Type validation, bounded JSON bodies, rate limiting, and 2FA sessions.
 */

import { createServer } from 'node:http';
import { sha256Hex } from './auth.mjs';
import { UUID_RE } from './antigravity.mjs';

const AUTH_BODY_LIMIT = 4 * 1024;
const API_BODY_LIMIT = 64 * 1024;

function parseAllowedOrigins(raw) {
  if (Array.isArray(raw)) {
    return new Set(raw.map((o) => o.trim()).filter(Boolean));
  }
  const source = typeof raw === 'string' && raw.trim() ? raw : 'https://arsennnnny.github.io';
  return new Set(
    source
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean),
  );
}

function getClientIp(req, trustProxy) {
  if (trustProxy) {
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.length > 0) {
      return forwarded.split(',')[0].trim();
    }
  }
  return req.socket?.remoteAddress || '127.0.0.1';
}

function getUserAgentHash(req) {
  const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '';
  return sha256Hex(ua);
}

function applySecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate');
  res.setHeader('Pragma', 'no-cache');
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none'");
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
}

function applyCorsHeaders(req, res, allowedOrigins) {
  const origin = req.headers.origin;
  if (!origin) {
    return true;
  }

  let matchedOrigin = null;
  for (const allowed of allowedOrigins) {
    if (allowed === origin) {
      matchedOrigin = allowed;
      break;
    }
  }
  if (matchedOrigin === null) {
    return false;
  }

  res.setHeader('Access-Control-Allow-Origin', matchedOrigin);
  res.setHeader('Vary', 'Origin');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PATCH, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
  res.setHeader('Access-Control-Max-Age', '600');

  if (req.headers['access-control-request-private-network'] === 'true') {
    res.setHeader('Access-Control-Allow-Private-Network', 'true');
  }
  return true;
}

function sendJson(res, statusCode, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.statusCode = statusCode;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Content-Length', Buffer.byteLength(body));
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.end(body);
}

async function readJsonBody(req, maxBytes) {
  const contentType = String(req.headers['content-type'] ?? '').toLowerCase();
  if (!contentType.startsWith('application/json')) {
    const err = new Error('Content-Type must be application/json');
    err.statusCode = 415;
    throw err;
  }

  const chunks = [];
  let total = 0;

  for await (const chunk of req) {
    total += chunk.length;
    if (total > maxBytes) {
      const err = new Error('Request payload too large');
      err.statusCode = 413;
      throw err;
    }
    chunks.push(chunk);
  }

  const text = Buffer.concat(chunks).toString('utf8');
  if (!text.trim()) {
    return {};
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    const err = new Error('Malformed JSON body');
    err.statusCode = 400;
    throw err;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    const err = new Error('JSON body must be an object');
    err.statusCode = 400;
    throw err;
  }

  return parsed;
}

function extractBearerToken(req) {
  const header = req.headers.authorization;
  if (typeof header !== 'string') {
    return null;
  }
  if (!header.startsWith('Bearer ')) {
    return null;
  }
  const token = header.slice('Bearer '.length).trim();
  return token.length >= 32 ? token : null;
}

function matchConversationRoute(pathname) {
  const prefix = '/api/conversations/';
  if (!pathname.startsWith(prefix)) {
    return null;
  }
  const rest = pathname.slice(prefix.length);
  const parts = rest.split('/');
  if (parts.length === 1 && UUID_RE.test(parts[0])) {
    return { conversationId: parts[0], subroute: null };
  }
  if (parts.length === 2 && UUID_RE.test(parts[0]) && parts[1] === 'messages') {
    return { conversationId: parts[0], subroute: 'messages' };
  }
  return { invalidId: true };
}

export function createBridgeServer({
  authService,
  rateLimiter,
  antigravity,
  allowedOrigins,
  trustProxy = false,
  logger = () => {},
}) {
  const originSet = parseAllowedOrigins(allowedOrigins);

  async function handleAuthLogin(req, res, clientIp) {
    const gate = rateLimiter.checkAuthAllowed(clientIp);
    if (!gate.allowed) {
      sendJson(
        res,
        429,
        { error: 'Too many authentication attempts. Try again later.' },
        { 'Retry-After': String(gate.retryAfterSeconds) },
      );
      return;
    }

    const body = await readJsonBody(req, AUTH_BODY_LIMIT);
    const challengeFp = sha256Hex(`${clientIp}|${getUserAgentHash(req)}`);
    const result = await authService.beginLogin(body.username, body.password, challengeFp);

    if (!result.ok) {
      rateLimiter.recordAuthFailure(clientIp);
      sendJson(res, 401, { error: 'Invalid credentials' });
      return;
    }

    sendJson(res, 200, {
      step: 'totp_required',
      challengeToken: result.challengeToken,
      expiresInSeconds: result.expiresInSeconds,
    });
  }

  async function handleVerify2fa(req, res, clientIp) {
    const gate = rateLimiter.checkAuthAllowed(clientIp);
    if (!gate.allowed) {
      sendJson(
        res,
        429,
        { error: 'Too many authentication attempts. Try again later.' },
        { 'Retry-After': String(gate.retryAfterSeconds) },
      );
      return;
    }

    const body = await readJsonBody(req, AUTH_BODY_LIMIT);
    const uaHash = getUserAgentHash(req);
    const challengeFp = sha256Hex(`${clientIp}|${uaHash}`);
    const result = await authService.completeTwoFactor(
      body.challengeToken,
      body.code,
      challengeFp,
      uaHash,
      { rememberDevice: body.rememberDevice === true },
    );

    if (!result.ok) {
      rateLimiter.recordAuthFailure(clientIp);
      sendJson(res, 401, { error: 'Invalid or expired 2FA code' });
      return;
    }

    rateLimiter.recordAuthSuccess(clientIp);
    const responsePayload = {
      authenticated: true,
      sessionToken: result.sessionToken,
      username: result.username,
      expiresInSeconds: result.expiresInSeconds,
      remainingRecoveryCodes: result.remainingRecoveryCodes,
    };
    if (result.deviceToken) {
      responsePayload.deviceToken = result.deviceToken;
    }
    sendJson(res, 200, responsePayload);
  }

  async function handleDeviceLogin(req, res, clientIp) {
    const gate = rateLimiter.checkAuthAllowed(clientIp);
    if (!gate.allowed) {
      sendJson(
        res,
        429,
        { error: 'Too many authentication attempts. Try again later.' },
        { 'Retry-After': String(gate.retryAfterSeconds) },
      );
      return;
    }

    const body = await readJsonBody(req, AUTH_BODY_LIMIT);
    const result = await authService.loginWithTrustedDevice(
      body.deviceToken,
      getUserAgentHash(req),
    );

    if (!result.ok) {
      rateLimiter.recordAuthFailure(clientIp);
      sendJson(res, 401, { error: 'Trusted device expired or revoked' });
      return;
    }

    rateLimiter.recordAuthSuccess(clientIp);
    sendJson(res, 200, {
      authenticated: true,
      sessionToken: result.sessionToken,
      deviceToken: result.deviceToken,
      username: result.username,
      expiresInSeconds: result.expiresInSeconds,
    });
  }

  async function handleAuthenticatedRoute(req, res, urlObj, session, rawToken) {
    const { method } = req;
    const { pathname } = urlObj;

    if (method === 'GET' && pathname === '/api/auth/me') {
      sendJson(res, 200, {
        username: session.username,
        expiresAt: new Date(session.expiresAt).toISOString(),
        conversationServiceAvailable: antigravity.hasConversationService(),
      });
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/logout') {
      const body = await readJsonBody(req, AUTH_BODY_LIMIT);
      authService.revokeSession(rawToken);
      if (typeof body.deviceToken === 'string') {
        await authService.revokeTrustedDevice(body.deviceToken);
      }
      sendJson(res, 200, { ok: true });
      return;
    }

    if (method === 'POST' && pathname === '/api/auth/logout-all') {
      const revoked = await authService.revokeAllSessions();
      sendJson(res, 200, { ok: true, revoked });
      return;
    }

    if (method === 'GET' && pathname === '/api/conversations') {
      const pageSize = Number(urlObj.searchParams.get('pageSize') ?? '30');
      const includeArchived = urlObj.searchParams.get('includeArchived') === 'true';
      const conversations = await antigravity.listConversations({
        pageSize,
        includeArchived,
      });
      sendJson(res, 200, { conversations });
      return;
    }

    if (method === 'POST' && pathname === '/api/conversations') {
      const body = await readJsonBody(req, API_BODY_LIMIT);
      const conversation = await antigravity.createConversation({
        prompt: body.prompt,
        title: body.title,
        model: body.model,
      });
      sendJson(res, 201, { conversation });
      return;
    }

    const match = matchConversationRoute(pathname);
    if (!match) {
      sendJson(res, 404, { error: 'Not found' });
      return;
    }
    if (match.invalidId) {
      sendJson(res, 400, { error: 'Invalid conversationId format' });
      return;
    }

    await handleConversationItemRoute(req, res, urlObj, match);
  }

  async function handleConversationItemRoute(req, res, urlObj, match) {
    const { method } = req;
    const { conversationId, subroute } = match;

    if (subroute === 'messages' && method === 'POST') {
      const body = await readJsonBody(req, API_BODY_LIMIT);
      const result = await antigravity.sendMessage(conversationId, body.content, {
        model: body.model,
      });
      sendJson(res, 202, result);
      return;
    }

    if (subroute === null && method === 'GET') {
      const data = await antigravity.getConversation(conversationId);
      sendJson(res, 200, data);
      return;
    }

    if (subroute === null && method === 'PATCH') {
      const body = await readJsonBody(req, API_BODY_LIMIT);
      const updated = await antigravity.updateConversation(conversationId, body);
      sendJson(res, 200, { conversation: updated });
      return;
    }

    if (subroute === null && method === 'DELETE') {
      const permanent = urlObj.searchParams.get('permanent') === 'true';
      const result = await antigravity.deleteConversation(conversationId, { permanent });
      sendJson(res, 200, result);
      return;
    }

    sendJson(res, 405, { error: 'Method not allowed' });
  }

  async function requestListener(req, res) {
    applySecurityHeaders(res);

    const corsAllowed = applyCorsHeaders(req, res, originSet);
    if (!corsAllowed) {
      sendJson(res, 403, { error: 'Origin not allowed' });
      return;
    }

    if (req.method === 'OPTIONS') {
      res.statusCode = 204;
      res.end();
      return;
    }

    const clientIp = getClientIp(req, trustProxy);
    const urlObj = new URL(req.url || '/', 'http://127.0.0.1');

    try {
      if (req.method === 'GET' && urlObj.pathname === '/api/health') {
        sendJson(res, 200, { ok: true });
        return;
      }

      if (req.method === 'POST' && urlObj.pathname === '/api/auth/login') {
        await handleAuthLogin(req, res, clientIp);
        return;
      }

      if (req.method === 'POST' && urlObj.pathname === '/api/auth/verify-2fa') {
        await handleVerify2fa(req, res, clientIp);
        return;
      }

      if (req.method === 'POST' && urlObj.pathname === '/api/auth/device-login') {
        await handleDeviceLogin(req, res, clientIp);
        return;
      }

      const rawToken = extractBearerToken(req);
      const session = authService.validateSession(rawToken, getUserAgentHash(req));
      if (!session) {
        sendJson(res, 401, { error: 'Authentication required' });
        return;
      }

      const apiGate = rateLimiter.checkApiAllowed(session.sessionHash);
      if (!apiGate.allowed) {
        sendJson(
          res,
          429,
          { error: 'Rate limit exceeded' },
          { 'Retry-After': String(apiGate.retryAfterSeconds) },
        );
        return;
      }

      await handleAuthenticatedRoute(req, res, urlObj, session, rawToken);
    } catch (err) {
      const status =
        Number.isInteger(err?.statusCode) && err.statusCode >= 400 && err.statusCode < 600
          ? err.statusCode
          : 500;
      const safeMessage = status >= 500 ? 'Internal server error' : err.message;
      sendJson(res, status, { error: safeMessage });
    } finally {
      logger({
        time: new Date().toISOString(),
        ip: sha256Hex(clientIp).slice(0, 10),
        method: req.method,
        path: urlObj.pathname,
        status: res.statusCode,
      });
    }
  }

  return createServer((req, res) => {
    requestListener(req, res).catch(() => {
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'Internal server error' });
      }
    });
  });
}
