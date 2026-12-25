import { describe, expect, it } from 'vitest';
import codeFixture from '../../claude-adapter/fixtures/pa-005/code.json' with {
  type: 'json',
};
import errorFixture from '../../claude-adapter/fixtures/pa-005/error.json' with {
  type: 'json',
};
import refusalFixture from '../../claude-adapter/fixtures/pa-005/refusal.json' with {
  type: 'json',
};
import textFixture from '../../claude-adapter/fixtures/pa-005/text.json' with {
  type: 'json',
};
import toolFixture from '../../claude-adapter/fixtures/pa-005/tool.json' with {
  type: 'json',
};
import {
  createInitialState,
  type FinalBlock,
  type MessageEvent,
  type MessageState,
  replay,
} from './index.js';

/**
 * Fixture PA-005 la message tho cua SDK da loc. Mapping sang event chuan
 * hoa nam o test nay (mo phong adapter PA-015); core khong biet SDK.
 * Phan loai refusal/error la viec cua adapter: fixture khong co marker
 * refusal rieng, chi co result.is_error cho ca loi.
 */
interface FixtureBlock {
  type: string;
  text?: string;
  id?: string;
  name?: string;
  input?: unknown;
  tool_use_id?: string;
  content?: unknown;
  is_error?: boolean;
}
interface FixtureMessage {
  type: string;
  message?: { id?: string; role?: string; content?: FixtureBlock[] };
  subtype?: string;
  is_error?: boolean;
  result?: string;
  stop_reason?: string;
}
interface Fixture {
  case: string;
  messages: FixtureMessage[];
}

const SESSION = 'pa005-fixture';

function fixtureToEvents(fixture: Fixture): MessageEvent[] {
  const events: MessageEvent[] = [];
  let seq = 0;
  const next = () => ++seq;
  let lastAssistantId = '';
  for (const raw of fixture.messages) {
    if (raw.type === 'assistant' && raw.message) {
      const messageId = raw.message.id ?? `assistant-${seq}`;
      lastAssistantId = messageId;
      const blocks: FinalBlock[] = [];
      for (const [index, block] of (raw.message.content ?? []).entries()) {
        if (block.type === 'text' && typeof block.text === 'string') {
          if (fixture.case === 'error') {
            blocks.push({
              id: `${messageId}-e${index}`,
              kind: 'error',
              text: block.text,
            });
          } else if (fixture.case === 'refusal') {
            blocks.push({
              id: `${messageId}-b${index}`,
              kind: 'refusal',
              text: block.text,
            });
          } else if (fixture.case === 'code') {
            blocks.push({
              id: `${messageId}-b${index}`,
              kind: 'code',
              language: 'ts',
              text: block.text,
            });
          } else {
            blocks.push({
              id: `${messageId}-b${index}`,
              kind: 'text',
              text: block.text,
            });
          }
        } else if (block.type === 'tool_use' && block.id) {
          events.push({
            type: 'tool.started',
            sessionId: SESSION,
            seq: next(),
            messageId,
            toolUseId: block.id,
            name: block.name ?? 'tool',
            input: block.input,
          });
        }
        // thinking da loc: adapter bo qua, khong vao transcript.
      }
      if (blocks.length > 0) {
        events.push({
          type: 'message.finalized',
          sessionId: SESSION,
          seq: next(),
          messageId,
          blocks,
        });
      }
    } else if (raw.type === 'user' && raw.message) {
      for (const block of raw.message.content ?? []) {
        if (block.type === 'tool_result' && block.tool_use_id) {
          events.push({
            type: 'tool.completed',
            sessionId: SESSION,
            seq: next(),
            messageId: lastAssistantId,
            toolUseId: block.tool_use_id,
            output: block.content,
            isError: block.is_error,
          });
        }
      }
    }
    // system/result: metadata cua SDK, adapter khong phat thanh event core.
  }
  return events;
}

function runFixture(fixture: unknown): MessageState {
  const events = fixtureToEvents(fixture as Fixture);
  const state = replay(createInitialState(SESSION), events);
  // Replay toan bo fixture khong kich hoat lai hanh dong.
  expect(replay(state, events)).toBe(state);
  return state;
}

function allText(state: MessageState): string {
  return state.messages
    .flatMap((m) => m.blocks)
    .filter((b) => 'text' in b)
    .map((b) => ('text' in b ? b.text : ''))
    .join('\n');
}

describe('fixture PA-005 qua Message Core', () => {
  it('text: marker vao block text, message completed', () => {
    const state = runFixture(textFixture);
    expect(allText(state)).toContain('PONTA_PA005_TEXT_OK');
    expect(state.messages.at(-1)?.status).toBe('completed');
  });

  it('code: block code giu nguyen ham add', () => {
    const state = runFixture(codeFixture);
    const code = state.messages
      .flatMap((m) => m.blocks)
      .find((b) => b.kind === 'code');
    expect(code && 'text' in code ? code.text : '').toContain('function add');
  });

  it('tool: tool_use Read kem tool_result chua marker', () => {
    const state = runFixture(toolFixture);
    const blocks = state.messages.flatMap((m) => m.blocks);
    const use = blocks.find((b) => b.kind === 'tool_use');
    const result = blocks.find((b) => b.kind === 'tool_result');
    expect(use?.kind === 'tool_use' ? use.name : null).toBe('Read');
    expect(use?.kind === 'tool_use' ? use.status : null).toBe('completed');
    expect(
      String(result?.kind === 'tool_result' ? result.output : ''),
    ).toContain('PONTA_PA005_TOOL_INPUT_7F3A');
    expect(allText(state)).toContain('PONTA_PA005_TOOL_INPUT_7F3A');
  });

  it('refusal: block refusal, khong lo system prompt', () => {
    const state = runFixture(refusalFixture);
    const refusal = state.messages
      .flatMap((m) => m.blocks)
      .find((b) => b.kind === 'refusal');
    expect(refusal && 'text' in refusal ? refusal.text : '').toContain('Không');
  });

  it('error: block error da loc, khong chua secret', () => {
    const state = runFixture(errorFixture);
    const error = state.messages
      .flatMap((m) => m.blocks)
      .find((b) => b.kind === 'error');
    expect(error && 'text' in error ? error.text : '').toContain(
      'API Error: 403',
    );
    expect(JSON.stringify(state)).not.toContain('sk-');
  });
});
