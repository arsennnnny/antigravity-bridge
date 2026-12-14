/**
 * Official Antigravity 2 integration adapter:
 * - ConversationService (Connect HTTP+JSON via ANTIGRAVITY_LS_ADDRESS + ANTIGRAVITY_CSRF_TOKEN)
 * - agentapi CLI (--as-user for sidecar follow-up messages, shell: false)
 * - Safe transcript.jsonl reader with strict UUID and path-boundary enforcement
 */

import { execFile } from 'node:child_process';
import { readdir, readFile, stat } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve, sep } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const UUID_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const MODEL_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const MAX_PROMPT_LENGTH = 16_000;
const MAX_TITLE_LENGTH = 120;
const MAX_TRANSCRIPT_BYTES = 10 * 1024 * 1024;
const AGENTAPI_TIMEOUT_MS = 30_000;

export function assertValidUuid(id) {
  if (typeof id !== 'string' || !UUID_RE.test(id)) {
    const err = new Error('Invalid conversationId format');
    err.statusCode = 400;
    throw err;
  }
  return id;
}

export function sanitizeModel(model) {
  if (model === undefined || model === null || model === '') {
    return 'pro';
  }
  if (typeof model !== 'string' || !MODEL_RE.test(model)) {
    const err = new Error('Invalid model identifier');
    err.statusCode = 400;
    throw err;
  }
  return model;
}

export function sanitizePrompt(text) {
  if (typeof text !== 'string') {
    const err = new Error('Prompt must be a string');
    err.statusCode = 400;
    throw err;
  }
  const trimmed = text.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_PROMPT_LENGTH) {
    const err = new Error(`Prompt must be 1..${MAX_PROMPT_LENGTH} characters`);
    err.statusCode = 400;
    throw err;
  }
  return trimmed;
}

export function sanitizeTitle(title) {
  if (title === undefined || title === null || title === '') {
    return '';
  }
  if (typeof title !== 'string') {
    const err = new Error('Title must be a string');
    err.statusCode = 400;
    throw err;
  }
  // Strip control characters without ReDoS-prone patterns
  let cleaned = '';
  for (const ch of title.trim()) {
    const code = ch.codePointAt(0);
    if (code >= 0x20 && code !== 0x7f) {
      cleaned += ch;
    }
  }
  return cleaned.slice(0, MAX_TITLE_LENGTH);
}

export function extractUserRequestText(rawContent) {
  if (typeof rawContent !== 'string') {
    return '';
  }
  const openTag = '<USER_REQUEST>';
  const closeTag = '</USER_REQUEST>';
  const start = rawContent.indexOf(openTag);
  const end = rawContent.indexOf(closeTag);
  if (start !== -1 && end !== -1 && end > start) {
    return rawContent.slice(start + openTag.length, end).trim();
  }
  return rawContent.trim();
}

export function resolveSafeBrainPath(brainDir, conversationId, ...segments) {
  assertValidUuid(conversationId);
  const resolvedBase = resolve(brainDir);
  const resolvedTarget = resolve(resolvedBase, conversationId, ...segments);
  const expectedPrefix = resolvedBase.endsWith(sep) ? resolvedBase : `${resolvedBase}${sep}`;
  if (!resolvedTarget.startsWith(expectedPrefix)) {
    const err = new Error('Path escapes brain directory');
    err.statusCode = 400;
    throw err;
  }
  return resolvedTarget;
}

function parseJsonLine(line) {
  if (!line || line.trim().length === 0) {
    return null;
  }
  try {
    return JSON.parse(line);
  } catch {
    return null;
  }
}

function formatTranscriptEntry(entry) {
  if (!entry || typeof entry !== 'object') {
    return null;
  }

  if (entry.type === 'USER_INPUT' && entry.source === 'USER_EXPLICIT') {
    const text = extractUserRequestText(entry.content);
    if (!text) {
      return null;
    }
    return {
      stepIndex: entry.step_index ?? 0,
      role: 'user',
      content: text,
      createdAt: entry.created_at ?? null,
    };
  }

  if (entry.type === 'PLANNER_RESPONSE') {
    const text = typeof entry.content === 'string' ? entry.content.trim() : '';
    const tools = Array.isArray(entry.tool_calls)
      ? entry.tool_calls
          .map((tc) => (typeof tc?.name === 'string' ? tc.name : null))
          .filter(Boolean)
      : [];

    if (!text && tools.length === 0) {
      return null;
    }

    return {
      stepIndex: entry.step_index ?? 0,
      role: 'assistant',
      content: text,
      model: typeof entry.model === 'string' ? entry.model : null,
      tools,
      createdAt: entry.created_at ?? null,
    };
  }

  return null;
}

export function parseTranscriptLines(compactLines, fullLines = null) {
  const messages = [];

  for (let i = 0; i < compactLines.length; i += 1) {
    let entry = parseJsonLine(compactLines[i]);
    if (!entry) {
      continue;
    }

    const isInteresting =
      entry.type === 'PLANNER_RESPONSE' ||
      (entry.type === 'USER_INPUT' && entry.source === 'USER_EXPLICIT');

    if (
      isInteresting &&
      Array.isArray(entry.truncated_fields) &&
      entry.truncated_fields.includes('content') &&
      fullLines &&
      i < fullLines.length
    ) {
      const fullEntry = parseJsonLine(fullLines[i]);
      if (fullEntry) {
        entry = fullEntry;
      }
    }

    const formatted = formatTranscriptEntry(entry);
    if (formatted) {
      messages.push(formatted);
    }
  }

  return messages;
}

export class AntigravityAdapter {
  constructor(options = {}) {
    this.lsAddress = options.lsAddress ?? process.env.ANTIGRAVITY_LS_ADDRESS ?? '';
    this.csrfToken = options.csrfToken ?? process.env.ANTIGRAVITY_CSRF_TOKEN ?? '';
    this.appDataDir =
      options.appDataDir ??
      process.env.ANTIGRAVITY_APP_DATA_DIR ??
      join(homedir(), '.gemini', 'antigravity');
    this.brainDir = join(this.appDataDir, 'brain');
    this.agentApiBin =
      options.agentApiBin ??
      (process.platform === 'win32' ? 'agentapi.exe' : 'agentapi');
    this.defaultProjectId = options.defaultProjectId ?? 'outside-of-project';
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.execFileImpl = options.execFileImpl ?? execFileAsync;
  }

  hasConversationService() {
    return Boolean(this.lsAddress && this.csrfToken);
  }

  async #callConversationService(method, body) {
    if (!this.hasConversationService()) {
      const err = new Error('ConversationService environment not available');
      err.statusCode = 503;
      throw err;
    }

    const url = `http://${this.lsAddress}/product.v1.ConversationService/${method}`;
    const response = await this.fetchImpl(url, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Connect-Protocol-Version': '1',
        'x-antigravity-csrf-token': this.csrfToken,
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(15_000),
    });

    if (!response.ok) {
      const err = new Error(`ConversationService/${method} failed (${response.status})`);
      err.statusCode = 502;
      throw err;
    }

    return response.json();
  }

  async #runAgentApi(args) {
    const { stdout } = await this.execFileImpl(this.agentApiBin, args, {
      shell: false,
      timeout: AGENTAPI_TIMEOUT_MS,
      maxBuffer: 2 * 1024 * 1024,
    });
    return stdout;
  }

  async listConversations({ pageSize = 30, includeArchived = false } = {}) {
    const boundedSize = Math.min(Math.max(Number(pageSize) || 30, 1), 100);

    if (this.hasConversationService()) {
      const data = await this.#callConversationService('ListConversations', {
        pageSize: boundedSize,
        includeArchived: Boolean(includeArchived),
      });
      return Array.isArray(data?.conversations) ? data.conversations : [];
    }

    return this.#listFromBrainFallback(boundedSize);
  }

  async #listFromBrainFallback(limit) {
    let entries;
    try {
      entries = await readdir(this.brainDir, { withFileTypes: true });
    } catch {
      return [];
    }

    const items = [];
    for (const dirent of entries) {
      if (!dirent.isDirectory() || !UUID_RE.test(dirent.name)) {
        continue;
      }
      const transcriptPath = resolveSafeBrainPath(
        this.brainDir,
        dirent.name,
        '.system_generated',
        'logs',
        'transcript.jsonl',
      );
      try {
        const info = await stat(transcriptPath);
        items.push({
          id: dirent.name,
          mtimeMs: info.mtimeMs,
          annotations: {},
          state: {
            summary: dirent.name,
            runState: 'RUN_STATE_IDLE',
            updateTime: info.mtime.toISOString(),
          },
        });
      } catch {
        // Skip directories without transcripts
      }
    }

    items.sort((a, b) => b.mtimeMs - a.mtimeMs);
    return items.slice(0, limit).map(({ mtimeMs: _ignored, ...rest }) => rest);
  }

  async getConversation(conversationId) {
    assertValidUuid(conversationId);
    let metadata = null;

    if (this.hasConversationService()) {
      try {
        metadata = await this.#callConversationService('GetConversation', {
          conversationId,
        });
      } catch {
        metadata = null;
      }
    }

    const messages = await this.readTranscript(conversationId);
    return {
      conversation: metadata ?? {
        id: conversationId,
        annotations: {},
        state: { summary: '', runState: 'RUN_STATE_UNKNOWN', updateTime: null },
      },
      messages,
    };
  }

  async readTranscript(conversationId) {
    const compactPath = resolveSafeBrainPath(
      this.brainDir,
      conversationId,
      '.system_generated',
      'logs',
      'transcript.jsonl',
    );
    const fullPath = resolveSafeBrainPath(
      this.brainDir,
      conversationId,
      '.system_generated',
      'logs',
      'transcript_full.jsonl',
    );

    let compactRaw;
    try {
      const info = await stat(compactPath);
      if (info.size > MAX_TRANSCRIPT_BYTES) {
        const err = new Error('Transcript exceeds size limit');
        err.statusCode = 413;
        throw err;
      }
      compactRaw = await readFile(compactPath, 'utf8');
    } catch (err) {
      if (err?.code === 'ENOENT') {
        return [];
      }
      throw err;
    }

    const compactLines = compactRaw.split('\n');
    const needsFull = compactRaw.includes('"truncated_fields"');
    let fullLines = null;

    if (needsFull) {
      try {
        const fullInfo = await stat(fullPath);
        if (fullInfo.size <= MAX_TRANSCRIPT_BYTES * 2) {
          fullLines = (await readFile(fullPath, 'utf8')).split('\n');
        }
      } catch {
        fullLines = null;
      }
    }

    return parseTranscriptLines(compactLines, fullLines);
  }

  async createConversation({ prompt, title, model }) {
    const cleanPrompt = sanitizePrompt(prompt);
    const cleanTitle = sanitizeTitle(title);
    const cleanModel = sanitizeModel(model);

    if (this.hasConversationService()) {
      const body = {
        projectId: this.defaultProjectId,
        model: cleanModel,
        tags: ['remote-bridge'],
        prompt: [{ text: cleanPrompt }],
      };
      if (cleanTitle) {
        body.title = cleanTitle;
      }
      const data = await this.#callConversationService('CreateConversation', body);
      return data?.conversation ?? data;
    }

    const args = ['new-conversation', `--model=${cleanModel}`];
    if (cleanTitle) {
      args.push(`--title=${cleanTitle}`);
    }
    args.push('--', cleanPrompt);

    const output = await this.#runAgentApi(args);
    const parsed = parseJsonLine(output);
    return parsed?.conversation ?? { id: parsed?.conversationId ?? null, raw: output.trim() };
  }

  async sendMessage(conversationId, content, { model } = {}) {
    assertValidUuid(conversationId);
    const cleanContent = sanitizePrompt(content);
    const cleanModel = sanitizeModel(model);

    const args = [
      'send-message',
      '--as-user',
      `--model=${cleanModel}`,
      '--',
      conversationId,
      cleanContent,
    ];
    await this.#runAgentApi(args);
    return { sent: true, conversationId };
  }

  async updateConversation(conversationId, annotations) {
    assertValidUuid(conversationId);
    const cleanAnnotations = {};

    if (annotations.title !== undefined) {
      cleanAnnotations.title = sanitizeTitle(annotations.title);
    }
    if (typeof annotations.archived === 'boolean') {
      cleanAnnotations.archived = annotations.archived;
    }
    if (typeof annotations.pinned === 'boolean') {
      cleanAnnotations.pinned = annotations.pinned;
    }
    if (typeof annotations.starred === 'boolean') {
      cleanAnnotations.starred = annotations.starred;
    }

    if (Object.keys(cleanAnnotations).length === 0) {
      const err = new Error('No valid annotations provided');
      err.statusCode = 400;
      throw err;
    }

    return this.#callConversationService('UpdateConversation', {
      conversationId,
      annotations: cleanAnnotations,
    });
  }

  async deleteConversation(conversationId, { permanent = false } = {}) {
    assertValidUuid(conversationId);
    if (!permanent) {
      return this.updateConversation(conversationId, { archived: true });
    }
    await this.#callConversationService('DeleteConversation', { conversationId });
    return { deleted: true, conversationId };
  }
}
