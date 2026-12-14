import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  AntigravityAdapter,
  assertValidUuid,
  extractUserRequestText,
  parseTranscriptLines,
  resolveSafeBrainPath,
  sanitizeModel,
  sanitizeTitle,
} from '../server/antigravity.mjs';

const SAMPLE_UUID = '3de7e98a-433d-482f-b647-06d49fae3343';

describe('AntigravityAdapter input hardening & transcript parsing', () => {
  it('accepts valid UUIDs and blocks path traversal / injection strings', () => {
    assert.equal(assertValidUuid(SAMPLE_UUID), SAMPLE_UUID);

    const badIds = [
      '../etc/passwd',
      '..%2f..%2fetc%2fpasswd',
      `${SAMPLE_UUID}/../../secret`,
      'not-a-uuid',
      '3DE7E98A-433D-482F-B647-06D49FAE3343',
      `${SAMPLE_UUID}; id`,
    ];
    for (const id of badIds) {
      assert.throws(() => assertValidUuid(id), /Invalid conversationId/);
      assert.throws(() => resolveSafeBrainPath('/tmp/brain', id, 'transcript.jsonl'));
    }
  });

  it('validates model names and strips control characters from titles', () => {
    assert.equal(sanitizeModel('pro'), 'pro');
    assert.equal(sanitizeModel('gemini-4-neon-high'), 'gemini-4-neon-high');
    assert.throws(() => sanitizeModel('pro; rm -rf /'), /Invalid model/);
    assert.throws(() => sanitizeModel('--bad-flag'), /Invalid model/);

    assert.equal(sanitizeTitle('Hello\x00\x1f World\nLine'), 'Hello WorldLine');
  });

  it('extracts user request cleanly without metadata tags', () => {
    const raw =
      '<USER_REQUEST>\nПривет, проверь код\n</USER_REQUEST>\n<ADDITIONAL_METADATA>\nTime\n</ADDITIONAL_METADATA>';
    assert.equal(extractUserRequestText(raw), 'Привет, проверь код');
  });

  it('parses transcript lines, resolves truncated full lines, and omits raw GENERIC tool dumps', () => {
    const compact = [
      JSON.stringify({
        step_index: 0,
        source: 'USER_EXPLICIT',
        type: 'USER_INPUT',
        content: '<USER_REQUEST>\nHello\n</USER_REQUEST>',
        created_at: '2026-12-14T10:00:00Z',
      }),
      JSON.stringify({
        step_index: 1,
        source: 'MODEL',
        type: 'GENERIC',
        content: 'SENSITIVE_STDOUT_SHOULD_NOT_LEAK',
      }),
      JSON.stringify({
        step_index: 2,
        source: 'MODEL',
        type: 'PLANNER_RESPONSE',
        content: 'truncated...',
        truncated_fields: ['content'],
        tool_calls: [{ name: 'read_file', args: { Path: '/secret' } }],
        created_at: '2026-12-14T10:00:05Z',
      }),
    ];
    const full = [
      compact[0],
      compact[1],
      JSON.stringify({
        step_index: 2,
        source: 'MODEL',
        type: 'PLANNER_RESPONSE',
        content: 'Full assistant answer here.',
        tool_calls: [{ name: 'read_file', args: { Path: '/secret' } }],
        created_at: '2026-12-14T10:00:05Z',
      }),
    ];

    const parsed = parseTranscriptLines(compact, full);
    assert.equal(parsed.length, 2);
    assert.equal(parsed[0].role, 'user');
    assert.equal(parsed[0].content, 'Hello');
    assert.equal(parsed[1].role, 'assistant');
    assert.equal(parsed[1].content, 'Full assistant answer here.');
    assert.deepEqual(parsed[1].tools, ['read_file']);
    assert.equal(JSON.stringify(parsed).includes('SENSITIVE_STDOUT'), false);
  });

  it('invokes agentapi via execFile with shell:false and -- argument terminator', async () => {
    const calls = [];
    const adapter = new AntigravityAdapter({
      lsAddress: '',
      csrfToken: '',
      execFileImpl: async (bin, args, opts) => {
        calls.push({ bin, args, opts });
        return { stdout: '{}', stderr: '' };
      },
    });

    await adapter.sendMessage(SAMPLE_UUID, '--dangerous-flag; $(whoami)', { model: 'flash' });
    assert.equal(calls.length, 1);
    assert.equal(calls[0].bin, 'agentapi');
    assert.equal(calls[0].opts.shell, false);
    assert.deepEqual(calls[0].args, [
      'send-message',
      '--as-user',
      '--model=flash',
      '--',
      SAMPLE_UUID,
      '--dangerous-flag; $(whoami)',
    ]);
  });
});
