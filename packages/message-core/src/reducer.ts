/**
 * Reducer thuan cua Message Core (PA-009): deterministic, khong I/O,
 * khong side effect, khong thuc thi tool, khong quyet dinh cap quyen.
 * Immutable voi structural sharing: chi nhanh thay doi moi co reference
 * moi; no-op/duplicate/replay/invalid giu nguyen reference state.
 *
 * Idempotent theo (sessionId, seq) — khong dedupe theo noi dung hay ID
 * don le. Seq theo session la thu tu chuan; message xep theo firstSeq,
 * block theo blockIndex; timestamp chi de hien thi.
 */
import type {
  ApplyResult,
  Approval,
  ApprovalDecision,
  Diagnostic,
  FinalBlock,
  Message,
  MessageBlock,
  MessageEvent,
  MessageState,
  SessionState,
  ToolResultBlock,
  ToolUseBlock,
} from './types.js';

export const DEFAULT_BUFFER_LIMIT = 256;
export const DEFAULT_BUFFER_MAX_BYTES = 1024 * 1024;
export const DEFAULT_MAX_GAP_SEQ = 1024;

const PLACEHOLDER_PREFIX = 'tool-placeholder:';
const DECISIONS: ApprovalDecision[] = [
  'approved',
  'rejected',
  'expired',
  'cancelled',
];
const KNOWN_TYPES = new Set([
  'message.started',
  'block.delta',
  'block.unknown',
  'message.error',
  'message.cancelled',
  'message.finalized',
  'tool.started',
  'tool.input-delta',
  'tool.input-completed',
  'tool.completed',
  'approval.requested',
  'approval.resolved',
  'snapshot',
]);

export interface CreateInitialStateOptions {
  /** So event toi da trong gap buffer (mac dinh 256). */
  bufferLimit?: number;
  bufferMaxEvents?: number;
  /** Tong byte toi da cua gap buffer (mac dinh 1MiB). */
  bufferMaxBytes?: number;
  /** Khoang trong seq toi da duoc buffer (mac dinh 1024). */
  maxGapSeq?: number;
}

function positiveInt(value: number | undefined, fallback: number): number {
  return typeof value === 'number' && Number.isInteger(value) && value >= 0
    ? value
    : fallback;
}

export function createInitialState(
  sessionId: string,
  options?: CreateInitialStateOptions,
): MessageState {
  return {
    sessionId,
    bufferLimit: positiveInt(
      options?.bufferMaxEvents ?? options?.bufferLimit,
      DEFAULT_BUFFER_LIMIT,
    ),
    bufferMaxBytes: positiveInt(
      options?.bufferMaxBytes,
      DEFAULT_BUFFER_MAX_BYTES,
    ),
    maxGapSeq: positiveInt(options?.maxGapSeq, DEFAULT_MAX_GAP_SEQ),
    messages: [],
    approvals: [],
    lastContiguousSeq: 0,
    highestSeenSeq: 0,
    needsResync: false,
    buffered: [],
    bufferedBytes: 0,
    seen: {},
  };
}

/** Alias cua createInitialState. */
export const createMessageState = createInitialState;

export function getSession(state: MessageState): SessionState {
  return state;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isNonEmptyString(value: unknown): value is string {
  return typeof value === 'string' && value.length > 0;
}

function cloneValue<T>(value: T): T {
  if (Array.isArray(value)) return value.map((item) => cloneValue(item)) as T;
  if (isRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value)) {
      if (item !== undefined) out[key] = cloneValue(item);
    }
    return out as T;
  }
  return value;
}

function canonical(value: unknown): string {
  if (value === undefined) return 'null';
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonical(item)).join(',')}]`;
  }
  if (isRecord(value)) {
    const parts = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`);
    return `{${parts.join(',')}}`;
  }
  return JSON.stringify(value) ?? 'null';
}

/** Lam sach text loi: khong lo secret/raw credential vao transcript. */
export function sanitizeErrorText(text: string): string {
  return text
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [redacted]')
    .replace(/\bsk-[A-Za-z0-9_-]{8,}\b/g, '[redacted]')
    .replace(
      /\b(api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|authorization)\b(\s*[:=]\s*)\S+/gi,
      '$1$2[redacted]',
    )
    .replace(/([a-z][a-z0-9+.-]*:\/\/)[^/@\s]+@/gi, '$1[redacted]@')
    .slice(0, 500);
}

// ---------- Runtime validation ----------

type Validation =
  | { ok: true; event: Record<string, unknown> }
  | { ok: false; diagnostic: Diagnostic };

function invalid(
  code: Diagnostic['code'],
  message: string,
  event: Record<string, unknown>,
  field?: string,
): Validation {
  const diagnostic: Diagnostic = {
    code,
    message,
    ...(isNonEmptyString(event.sessionId)
      ? { sessionId: event.sessionId }
      : {}),
    ...(typeof event.seq === 'number' ? { seq: event.seq } : {}),
    ...(isNonEmptyString(event.type) ? { type: event.type } : {}),
    ...(field ? { field } : {}),
  };
  return { ok: false, diagnostic };
}

function validateFinalBlock(block: unknown): boolean {
  if (!isRecord(block) || !isNonEmptyString(block.id)) return false;
  if (block.blockIndex !== undefined && typeof block.blockIndex !== 'number') {
    return false;
  }
  switch (block.kind) {
    case 'text':
    case 'code':
    case 'refusal':
    case 'error':
      return typeof block.text === 'string';
    case 'tool_use':
      return block.name === undefined || typeof block.name === 'string';
    case 'tool_result':
      return isNonEmptyString(block.toolUseId) && 'output' in block;
    case 'unknown':
      return true;
    default:
      return false;
  }
}

function validateSnapshotMessage(message: unknown): boolean {
  if (!isRecord(message) || !isNonEmptyString(message.id)) return false;
  if (!['user', 'assistant', 'system'].includes(message.role as string)) {
    return false;
  }
  if (
    !['streaming', 'completed', 'failed', 'cancelled'].includes(
      message.status as string,
    )
  ) {
    return false;
  }
  return Array.isArray(message.blocks);
}

export function validateMessageEvent(event: unknown): Validation {
  if (!isRecord(event)) {
    return {
      ok: false,
      diagnostic: {
        code: 'invalid_envelope',
        message: 'event khong phai object',
      },
    };
  }
  if (!isNonEmptyString(event.sessionId)) {
    return invalid('invalid_envelope', 'thieu sessionId', event, 'sessionId');
  }
  if (!isNonEmptyString(event.type)) {
    return invalid('invalid_envelope', 'thieu type', event, 'type');
  }
  if (
    typeof event.seq !== 'number' ||
    !Number.isInteger(event.seq) ||
    event.seq < 0 ||
    (event.seq === 0 && event.type !== 'snapshot')
  ) {
    return invalid('invalid_envelope', 'seq khong hop le', event, 'seq');
  }
  if (!KNOWN_TYPES.has(event.type)) {
    return invalid(
      'unknown_type',
      `type khong duoc ho tro: ${event.type}`,
      event,
      'type',
    );
  }
  const bad = (field: string) =>
    invalid('invalid_payload', `truong khong hop le: ${field}`, event, field);
  const needId = (field: string) => isNonEmptyString(event[field]);
  const optString = (field: string) =>
    event[field] === undefined || typeof event[field] === 'string';
  const optNumber = (field: string) =>
    event[field] === undefined || typeof event[field] === 'number';

  switch (event.type) {
    case 'message.started':
      if (!needId('messageId')) return bad('messageId');
      if (!['user', 'assistant', 'system'].includes(event.role as string)) {
        return bad('role');
      }
      break;
    case 'block.delta':
      if (!needId('messageId')) return bad('messageId');
      if (!needId('blockId')) return bad('blockId');
      if (!['text', 'code', 'refusal'].includes(event.blockKind as string)) {
        return bad('blockKind');
      }
      if (typeof event.delta !== 'string') return bad('delta');
      if (!optNumber('blockIndex')) return bad('blockIndex');
      if (!optString('language')) return bad('language');
      break;
    case 'block.unknown':
      if (!needId('messageId')) return bad('messageId');
      if (!needId('blockId')) return bad('blockId');
      if (!optNumber('blockIndex')) return bad('blockIndex');
      break;
    case 'message.error':
      if (!needId('messageId')) return bad('messageId');
      if (!needId('blockId')) return bad('blockId');
      if (typeof event.text !== 'string') return bad('text');
      if (!optString('code')) return bad('code');
      break;
    case 'message.cancelled':
      if (!needId('messageId')) return bad('messageId');
      break;
    case 'message.finalized':
      if (!needId('messageId')) return bad('messageId');
      if (!Array.isArray(event.blocks)) return bad('blocks');
      if (!event.blocks.every(validateFinalBlock)) return bad('blocks');
      if (
        event.role !== undefined &&
        !['user', 'assistant', 'system'].includes(event.role as string)
      ) {
        return bad('role');
      }
      break;
    case 'tool.started':
      if (!needId('messageId')) return bad('messageId');
      if (!needId('toolUseId')) return bad('toolUseId');
      if (!needId('name')) return bad('name');
      if (!optString('parentToolUseId')) return bad('parentToolUseId');
      break;
    case 'tool.input-delta':
      if (!needId('toolUseId')) return bad('toolUseId');
      if (typeof event.delta !== 'string') return bad('delta');
      if (!optString('messageId')) return bad('messageId');
      break;
    case 'tool.input-completed':
      if (!needId('toolUseId')) return bad('toolUseId');
      if (!optString('messageId')) return bad('messageId');
      break;
    case 'tool.completed':
      if (!needId('toolUseId')) return bad('toolUseId');
      if (!('output' in event)) return bad('output');
      if (!optString('messageId')) return bad('messageId');
      if (!optString('blockId')) return bad('blockId');
      if (!optString('parentToolUseId')) return bad('parentToolUseId');
      if (event.isError !== undefined && typeof event.isError !== 'boolean') {
        return bad('isError');
      }
      break;
    case 'approval.requested':
      if (!needId('approvalId')) return bad('approvalId');
      if (!optString('toolUseId')) return bad('toolUseId');
      if (!optString('title')) return bad('title');
      if (!optString('detail')) return bad('detail');
      break;
    case 'approval.resolved':
      if (!needId('approvalId')) return bad('approvalId');
      if (!DECISIONS.includes(event.decision as ApprovalDecision)) {
        return bad('decision');
      }
      break;
    case 'snapshot':
      if (!Array.isArray(event.messages)) return bad('messages');
      if (!event.messages.every(validateSnapshotMessage))
        return bad('messages');
      if (!Array.isArray(event.approvals)) return bad('approvals');
      if (
        !event.approvals.every(
          (a) =>
            isRecord(a) &&
            isNonEmptyString(a.id) &&
            ['pending', ...DECISIONS].includes(a.status as string),
        )
      ) {
        return bad('approvals');
      }
      break;
  }
  return { ok: true, event };
}

// ---------- Ordering / structural helpers ----------

function compareBlocks(a: MessageBlock, b: MessageBlock): number {
  return (
    a.blockIndex - b.blockIndex ||
    a.firstSeq - b.firstSeq ||
    (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
  );
}

function sortBlocks(blocks: readonly MessageBlock[]): MessageBlock[] {
  return [...blocks].sort(compareBlocks);
}

function nextBlockIndex(message: Message): number {
  return message.blocks.reduce((max, b) => Math.max(max, b.blockIndex + 1), 0);
}

function replaceMessage(session: SessionState, message: Message): SessionState {
  const index = session.messages.findIndex((m) => m.id === message.id);
  if (index === -1) {
    const messages = [...session.messages, message].sort(
      (a, b) => a.firstSeq - b.firstSeq || (a.id < b.id ? -1 : 1),
    );
    return { ...session, messages };
  }
  if (session.messages[index] === message) return session;
  return {
    ...session,
    messages: session.messages.map((m, i) => (i === index ? message : m)),
  };
}

function removeMessage(session: SessionState, messageId: string): SessionState {
  return {
    ...session,
    messages: session.messages.filter((m) => m.id !== messageId),
  };
}

function getOrCreateMessage(
  session: SessionState,
  messageId: string,
  seq: number,
  role: Message['role'] = 'assistant',
  timestamp?: string | number,
): { session: SessionState; message: Message } {
  const existing = session.messages.find((m) => m.id === messageId);
  if (existing) return { session, message: existing };
  const message: Message = {
    id: messageId,
    firstSeq: seq,
    role,
    status: 'streaming',
    blocks: [],
    ...(timestamp !== undefined ? { timestamp } : {}),
  };
  return { session: replaceMessage(session, message), message };
}

function findTool(
  session: SessionState,
  toolUseId: string,
): { message: Message; block: ToolUseBlock } | undefined {
  for (const message of session.messages) {
    const block = message.blocks.find(
      (b): b is ToolUseBlock => b.kind === 'tool_use' && b.id === toolUseId,
    );
    if (block) return { message, block };
  }
  return undefined;
}

function findToolResult(
  session: SessionState,
  toolUseId: string,
): { message: Message; block: ToolResultBlock } | undefined {
  for (const message of session.messages) {
    const block = message.blocks.find(
      (b): b is ToolResultBlock =>
        b.kind === 'tool_result' && b.toolUseId === toolUseId,
    );
    if (block) return { message, block };
  }
  return undefined;
}

function ensureTool(
  session: SessionState,
  toolUseId: string,
  seq: number,
  messageId?: string,
): { session: SessionState; message: Message; block: ToolUseBlock } {
  const found = findTool(session, toolUseId);
  if (found) return { session, ...found };
  const created = getOrCreateMessage(
    session,
    messageId ?? `${PLACEHOLDER_PREFIX}${toolUseId}`,
    seq,
  );
  const block: ToolUseBlock = {
    id: toolUseId,
    blockIndex: nextBlockIndex(created.message),
    firstSeq: seq,
    kind: 'tool_use',
    name: null,
    inputText: '',
    status: 'requested',
  };
  const message = {
    ...created.message,
    blocks: sortBlocks([...created.message.blocks, block]),
  };
  return { session: replaceMessage(created.session, message), message, block };
}

function updateToolBlock(
  session: SessionState,
  toolUseId: string,
  update: (block: ToolUseBlock) => ToolUseBlock,
): SessionState {
  const found = findTool(session, toolUseId);
  if (!found) return session;
  const block = update(found.block);
  if (block === found.block) return session;
  const message = {
    ...found.message,
    blocks: found.message.blocks.map((b) => (b === found.block ? block : b)),
  };
  return replaceMessage(session, message);
}

function completeToolInput(block: ToolUseBlock): ToolUseBlock {
  if (block.inputComplete) return block;
  if (!block.inputText || block.input !== undefined) {
    return { ...block, inputComplete: true };
  }
  try {
    const input = JSON.parse(block.inputText) as unknown;
    const { inputParseError: _drop, ...rest } = block;
    return { ...rest, input, inputComplete: true };
  } catch {
    return { ...block, inputComplete: true, inputParseError: true };
  }
}

function finalToBlock(
  final: FinalBlock,
  existing: MessageBlock | undefined,
  position: number,
  seq: number,
): MessageBlock {
  const blockIndex = existing?.blockIndex ?? final.blockIndex ?? position;
  const firstSeq = existing?.firstSeq ?? seq;
  switch (final.kind) {
    case 'unknown':
      if (existing?.kind === 'unknown') return existing;
      return {
        id: final.id,
        blockIndex,
        firstSeq,
        kind: 'unknown',
        raw: cloneValue(final.raw),
      };
    case 'tool_use': {
      const prev = existing?.kind === 'tool_use' ? existing : undefined;
      return {
        id: final.id,
        blockIndex,
        firstSeq,
        kind: 'tool_use',
        name: final.name ?? prev?.name ?? null,
        ...((final.parentToolUseId ?? prev?.parentToolUseId)
          ? { parentToolUseId: final.parentToolUseId ?? prev?.parentToolUseId }
          : {}),
        ...((final.input ?? prev?.input)
          ? { input: cloneValue(final.input ?? prev?.input) }
          : {}),
        inputText: final.inputText ?? prev?.inputText ?? '',
        ...(prev?.inputComplete ? { inputComplete: true } : {}),
        ...(prev?.inputParseError ? { inputParseError: true } : {}),
        status: prev?.status ?? 'requested',
      };
    }
    case 'tool_result':
      return {
        id: final.id,
        blockIndex,
        firstSeq,
        kind: 'tool_result',
        toolUseId: final.toolUseId,
        output: cloneValue(final.output),
        ...(final.isError ? { isError: true } : {}),
      };
    case 'error':
      return {
        id: final.id,
        blockIndex,
        firstSeq,
        kind: 'error',
        text: sanitizeErrorText(final.text),
        ...(final.code !== undefined ? { code: final.code } : {}),
      };
    default:
      return {
        id: final.id,
        blockIndex,
        firstSeq,
        kind: final.kind,
        text: final.text,
        ...(final.language !== undefined ? { language: final.language } : {}),
      };
  }
}

// ---------- Semantics (immutable, structural sharing) ----------

interface SemanticResult {
  session: SessionState;
  conflict: boolean;
}

function applySemantics(
  session: SessionState,
  event: Record<string, unknown>,
): SemanticResult {
  const seq = event.seq as number;
  const timestamp =
    typeof event.timestamp === 'string' || typeof event.timestamp === 'number'
      ? event.timestamp
      : undefined;
  const done = (next: SessionState, conflict = false): SemanticResult => ({
    session: next,
    conflict,
  });

  switch (event.type) {
    case 'message.started': {
      const { session: next } = getOrCreateMessage(
        session,
        event.messageId as string,
        seq,
        event.role as Message['role'],
        timestamp,
      );
      return done(next);
    }
    case 'block.delta': {
      const created = getOrCreateMessage(
        session,
        event.messageId as string,
        seq,
        'assistant',
        timestamp,
      );
      const { message } = created;
      if (message.status !== 'streaming') return done(created.session);
      const existing = message.blocks.find((b) => b.id === event.blockId);
      let blocks: MessageBlock[];
      if (existing) {
        if (!('text' in existing) || existing.kind === 'error') {
          return done(created.session);
        }
        const updated = {
          ...existing,
          text: existing.text + (event.delta as string),
          ...(typeof event.language === 'string'
            ? { language: event.language }
            : {}),
        };
        blocks = message.blocks.map((b) => (b === existing ? updated : b));
      } else {
        blocks = sortBlocks([
          ...message.blocks,
          {
            id: event.blockId as string,
            blockIndex:
              typeof event.blockIndex === 'number'
                ? event.blockIndex
                : nextBlockIndex(message),
            firstSeq: seq,
            kind: event.blockKind as 'text' | 'code' | 'refusal',
            text: event.delta as string,
            ...(typeof event.language === 'string'
              ? { language: event.language }
              : {}),
          },
        ]);
      }
      return done(replaceMessage(created.session, { ...message, blocks }));
    }
    case 'block.unknown': {
      const created = getOrCreateMessage(
        session,
        event.messageId as string,
        seq,
        'assistant',
        timestamp,
      );
      const { message } = created;
      if (message.status !== 'streaming') return done(created.session);
      if (message.blocks.some((b) => b.id === event.blockId)) {
        return done(created.session);
      }
      const blocks = sortBlocks([
        ...message.blocks,
        {
          id: event.blockId as string,
          blockIndex:
            typeof event.blockIndex === 'number'
              ? event.blockIndex
              : nextBlockIndex(message),
          firstSeq: seq,
          kind: 'unknown' as const,
          raw: cloneValue(event.raw),
        },
      ]);
      return done(replaceMessage(created.session, { ...message, blocks }));
    }
    case 'message.error': {
      const created = getOrCreateMessage(
        session,
        event.messageId as string,
        seq,
        'assistant',
        timestamp,
      );
      const { message } = created;
      const text = sanitizeErrorText(event.text as string);
      if (message.status !== 'streaming') {
        const same =
          message.status === 'failed' &&
          message.blocks.some(
            (b) =>
              b.kind === 'error' && b.id === event.blockId && b.text === text,
          );
        return done(created.session, !same);
      }
      const blocks = message.blocks.some((b) => b.id === event.blockId)
        ? message.blocks
        : sortBlocks([
            ...message.blocks,
            {
              id: event.blockId as string,
              blockIndex:
                typeof event.blockIndex === 'number'
                  ? event.blockIndex
                  : nextBlockIndex(message),
              firstSeq: seq,
              kind: 'error' as const,
              text,
              ...(typeof event.code === 'string' ? { code: event.code } : {}),
            },
          ]);
      return done(
        replaceMessage(created.session, {
          ...message,
          blocks,
          status: 'failed',
        }),
      );
    }
    case 'message.cancelled': {
      const created = getOrCreateMessage(
        session,
        event.messageId as string,
        seq,
        'assistant',
        timestamp,
      );
      const { message } = created;
      if (message.status !== 'streaming') {
        return done(created.session, message.status !== 'cancelled');
      }
      return done(
        replaceMessage(created.session, { ...message, status: 'cancelled' }),
      );
    }
    case 'message.finalized': {
      const created = getOrCreateMessage(
        session,
        event.messageId as string,
        seq,
        (event.role as Message['role']) ?? 'assistant',
        timestamp,
      );
      const { message } = created;
      const finals = event.blocks as FinalBlock[];
      if (message.status !== 'streaming') {
        if (message.status !== 'completed') return done(created.session, true);
        const byId = new Map(message.blocks.map((b) => [b.id, b]));
        const same = finals.every((final, i) => {
          const normalized = finalToBlock(final, byId.get(final.id), i, seq);
          return canonical(normalized) === canonical(byId.get(final.id));
        });
        return done(created.session, !same);
      }
      const byId = new Map(message.blocks.map((b) => [b.id, b]));
      const blocks: MessageBlock[] = [];
      const finalIds = new Set<string>();
      finals.forEach((final, i) => {
        if (finalIds.has(final.id)) return;
        finalIds.add(final.id);
        blocks.push(finalToBlock(final, byId.get(final.id), i, seq));
      });
      for (const block of message.blocks) {
        if (finalIds.has(block.id)) continue;
        if (
          block.kind === 'unknown' ||
          block.kind === 'tool_result' ||
          (block.kind === 'tool_use' && block.status !== 'requested')
        ) {
          blocks.push(block);
        }
      }
      const synced = blocks.map((block) => {
        if (block.kind !== 'tool_use' || block.status !== 'requested')
          return block;
        const result = blocks.find(
          (b): b is ToolResultBlock =>
            b.kind === 'tool_result' && b.toolUseId === block.id,
        );
        return result
          ? {
              ...block,
              status: result.isError
                ? ('failed' as const)
                : ('completed' as const),
            }
          : block;
      });
      return done(
        replaceMessage(created.session, {
          ...message,
          blocks: sortBlocks(synced),
          status: 'completed',
          ...(typeof event.stopReason === 'string'
            ? { stopReason: event.stopReason }
            : {}),
        }),
      );
    }
    case 'tool.started': {
      const toolUseId = event.toolUseId as string;
      const ensured = ensureTool(
        session,
        toolUseId,
        seq,
        event.messageId as string,
      );
      let next = updateToolBlock(ensured.session, toolUseId, (block) => {
        const name = block.name === null ? (event.name as string) : block.name;
        const parentToolUseId =
          block.parentToolUseId ??
          (isNonEmptyString(event.parentToolUseId)
            ? event.parentToolUseId
            : undefined);
        const input =
          block.input === undefined && event.input !== undefined
            ? cloneValue(event.input)
            : block.input;
        if (
          name === block.name &&
          parentToolUseId === block.parentToolUseId &&
          input === block.input
        ) {
          return block;
        }
        return {
          ...block,
          name,
          ...(parentToolUseId !== undefined ? { parentToolUseId } : {}),
          ...(input !== undefined ? { input } : {}),
        };
      });
      const found = findTool(next, toolUseId);
      if (
        found?.message.id.startsWith(PLACEHOLDER_PREFIX) &&
        found.message.id !== event.messageId
      ) {
        const result = findToolResult(next, toolUseId);
        const moving: MessageBlock[] =
          result && result.message === found.message
            ? [found.block, result.block]
            : [found.block];
        const placeholder = {
          ...found.message,
          blocks: found.message.blocks.filter((b) => !moving.includes(b)),
        };
        next =
          placeholder.blocks.length === 0
            ? removeMessage(next, placeholder.id)
            : replaceMessage(next, placeholder);
        const target = getOrCreateMessage(
          next,
          event.messageId as string,
          seq,
          'assistant',
          timestamp,
        );
        next = replaceMessage(target.session, {
          ...target.message,
          blocks: sortBlocks([...target.message.blocks, ...moving]),
        });
      }
      return done(next);
    }
    case 'tool.input-delta': {
      const toolUseId = event.toolUseId as string;
      const ensured = ensureTool(
        session,
        toolUseId,
        seq,
        isNonEmptyString(event.messageId) ? event.messageId : undefined,
      );
      const next = updateToolBlock(ensured.session, toolUseId, (block) => {
        if (block.inputComplete) return block;
        if (block.input !== undefined && block.inputText === '') return block;
        return {
          ...block,
          inputText: block.inputText + (event.delta as string),
        };
      });
      return done(next);
    }
    case 'tool.input-completed': {
      const toolUseId = event.toolUseId as string;
      const ensured = ensureTool(
        session,
        toolUseId,
        seq,
        isNonEmptyString(event.messageId) ? event.messageId : undefined,
      );
      return done(
        updateToolBlock(ensured.session, toolUseId, completeToolInput),
      );
    }
    case 'tool.completed': {
      const toolUseId = event.toolUseId as string;
      const existingResult = findToolResult(session, toolUseId);
      if (existingResult) {
        const same =
          Boolean(existingResult.block.isError) === Boolean(event.isError) &&
          canonical(existingResult.block.output) === canonical(event.output);
        return done(session, !same);
      }
      const ensured = ensureTool(
        session,
        toolUseId,
        seq,
        isNonEmptyString(event.messageId) ? event.messageId : undefined,
      );
      let next = updateToolBlock(ensured.session, toolUseId, (block) => {
        const completed = completeToolInput(block);
        return {
          ...completed,
          status: event.isError ? ('failed' as const) : ('completed' as const),
          ...(completed.parentToolUseId === undefined &&
          isNonEmptyString(event.parentToolUseId)
            ? { parentToolUseId: event.parentToolUseId }
            : {}),
        };
      });
      const found = findTool(next, toolUseId);
      if (!found) return done(next);
      const resultBlock: ToolResultBlock = {
        id: isNonEmptyString(event.blockId)
          ? event.blockId
          : `tool-result:${toolUseId}`,
        blockIndex: found.block.blockIndex,
        firstSeq: seq,
        kind: 'tool_result',
        toolUseId,
        output: cloneValue(event.output),
        ...(event.isError ? { isError: true } : {}),
      };
      next = replaceMessage(next, {
        ...found.message,
        blocks: sortBlocks([...found.message.blocks, resultBlock]),
      });
      return done(next);
    }
    case 'approval.requested': {
      if (session.approvals.some((a) => a.id === event.approvalId)) {
        return done(session);
      }
      const approval: Approval = {
        id: event.approvalId as string,
        status: 'pending',
        ...(isNonEmptyString(event.toolUseId)
          ? { toolUseId: event.toolUseId }
          : {}),
        ...(typeof event.title === 'string' ? { title: event.title } : {}),
        ...(typeof event.detail === 'string' ? { detail: event.detail } : {}),
      };
      return done({ ...session, approvals: [...session.approvals, approval] });
    }
    case 'approval.resolved': {
      const approval = session.approvals.find((a) => a.id === event.approvalId);
      if (approval?.status !== 'pending') return done(session);
      return done({
        ...session,
        approvals: session.approvals.map((a) =>
          a === approval
            ? { ...a, status: event.decision as ApprovalDecision }
            : a,
        ),
      });
    }
    default:
      return done(session);
  }
}

function normalizeSnapshotMessages(
  messages: readonly Message[],
  seq: number,
): Message[] {
  return messages
    .map((message, index) => {
      const raw = message as unknown as Record<string, unknown>;
      const blocks = (
        message.blocks as unknown as Record<string, unknown>[]
      ).map(
        (block, blockPos) =>
          ({
            ...cloneValue(block),
            blockIndex:
              typeof block.blockIndex === 'number'
                ? block.blockIndex
                : blockPos,
            firstSeq: typeof block.firstSeq === 'number' ? block.firstSeq : seq,
          }) as unknown as MessageBlock,
      );
      return {
        ...message,
        firstSeq:
          typeof raw.firstSeq === 'number'
            ? raw.firstSeq
            : seq - (messages.length - 1 - index),
        blocks: sortBlocks(blocks),
      };
    })
    .sort((a, b) => a.firstSeq - b.firstSeq || (a.id < b.id ? -1 : 1));
}

function drainBuffer(session: SessionState): SemanticResult {
  let current = session;
  let conflict = false;
  let index = 0;
  while (index < current.buffered.length) {
    const event = current.buffered[index];
    if (!event || event.seq !== current.lastContiguousSeq + 1) break;
    const applied = applySemantics(
      current,
      event as unknown as Record<string, unknown>,
    );
    current = {
      ...applied.session,
      seen: { ...current.seen, [String(event.seq)]: canonical(event) },
      lastContiguousSeq: event.seq,
    };
    if (applied.conflict) conflict = true;
    index += 1;
  }
  if (index > 0) {
    const buffered = current.buffered.slice(index);
    current = {
      ...current,
      buffered,
      bufferedBytes: buffered.reduce(
        (sum, e) => sum + utf8ByteLength(canonical(e)),
        0,
      ),
    };
  }
  return { session: current, conflict };
}

function refreshResync(session: SessionState): SessionState {
  const needsResync = session.highestSeenSeq > session.lastContiguousSeq;
  return needsResync === session.needsResync
    ? session
    : { ...session, needsResync };
}

function utf8ByteLength(text: string): number {
  let bytes = 0;
  for (const char of text) {
    const code = char.codePointAt(0) ?? 0;
    bytes += code < 0x80 ? 1 : code < 0x800 ? 2 : code < 0x10000 ? 3 : 4;
  }
  return bytes;
}

export function applyMessageEvent(
  state: MessageState,
  event: unknown,
): ApplyResult {
  const validation = validateMessageEvent(event);
  if (!validation.ok) {
    return {
      state,
      status: 'invalid',
      diagnostic: validation.diagnostic,
      ...(validation.diagnostic.sessionId
        ? { sessionId: validation.diagnostic.sessionId }
        : {}),
      ...(validation.diagnostic.seq !== undefined
        ? { seq: validation.diagnostic.seq }
        : {}),
    };
  }
  const record = validation.event;
  const sessionId = record.sessionId as string;
  const seq = record.seq as number;
  const type = record.type as string;
  if (sessionId !== state.sessionId) {
    return {
      state,
      status: 'invalid',
      sessionId,
      seq,
      diagnostic: {
        code: 'session_mismatch',
        message: `event thuoc session ${sessionId}, state thuoc session ${state.sessionId}`,
        sessionId,
        seq,
        type,
      },
    };
  }
  const session = state;
  const fingerprint = canonical(record);
  const result = (
    status: ApplyResult['status'],
    next: MessageState,
    diagnostic?: Diagnostic,
  ): ApplyResult => ({
    state: next,
    status,
    sessionId,
    seq,
    ...(diagnostic ? { diagnostic } : {}),
  });
  const conflictDiagnostic: Diagnostic = {
    code: 'conflict',
    message: 'cung (sessionId, seq) khac noi dung, khong ghi de',
    sessionId,
    seq,
    type,
  };

  if (type === 'snapshot') {
    const fresh =
      session.lastContiguousSeq === 0 && Object.keys(session.seen).length === 0;
    if (
      seq < session.lastContiguousSeq ||
      (seq === session.lastContiguousSeq && !fresh)
    ) {
      const seenBefore = session.seen[String(seq)];
      return seenBefore !== undefined && seenBefore !== fingerprint
        ? result('conflict', state, conflictDiagnostic)
        : result('duplicate', state);
    }
    let next: SessionState = {
      ...session,
      messages: normalizeSnapshotMessages(record.messages as Message[], seq),
      approvals: cloneValue(record.approvals) as Approval[],
      lastContiguousSeq: seq,
      highestSeenSeq: Math.max(session.highestSeenSeq, seq),
      seen: { [String(seq)]: fingerprint },
      buffered: session.buffered.filter((e) => e.seq > seq),
      bufferedBytes: session.buffered
        .filter((e) => e.seq > seq)
        .reduce((sum, e) => sum + utf8ByteLength(canonical(e)), 0),
    };
    const drained = drainBuffer(next);
    next = refreshResync(drained.session);
    return result(
      drained.conflict ? 'conflict' : 'applied',
      next,
      drained.conflict ? conflictDiagnostic : undefined,
    );
  }

  if (seq <= session.lastContiguousSeq) {
    const seenBefore = session.seen[String(seq)];
    return seenBefore !== undefined && seenBefore !== fingerprint
      ? result('conflict', state, conflictDiagnostic)
      : result('duplicate', state);
  }
  const bufferedBefore = session.buffered.find((e) => e.seq === seq);
  if (bufferedBefore) {
    return canonical(bufferedBefore) === fingerprint
      ? result('duplicate', state)
      : result('conflict', state, conflictDiagnostic);
  }

  const highestSeenSeq = Math.max(session.highestSeenSeq, seq);
  if (seq > session.lastContiguousSeq + 1) {
    const gap = seq - session.lastContiguousSeq - 1;
    const bufferedBytes = session.bufferedBytes;
    const eventBytes = utf8ByteLength(fingerprint);
    if (
      gap > session.maxGapSeq ||
      session.buffered.length >= session.bufferLimit ||
      bufferedBytes + eventBytes > session.bufferMaxBytes
    ) {
      return result('overflow', state, {
        code: 'resync_required',
        message: 'gap buffer vuot gioi han, can resync',
        sessionId,
        seq,
        type,
      });
    }
    const buffered = [
      ...session.buffered,
      cloneValue(record) as unknown as MessageEvent,
    ].sort((a, b) => a.seq - b.seq);
    const next = refreshResync({
      ...session,
      highestSeenSeq,
      buffered,
      bufferedBytes: bufferedBytes + eventBytes,
    });
    return result('buffered', next);
  }

  const applied = applySemantics(session, record);
  let next: SessionState = {
    ...applied.session,
    highestSeenSeq: Math.max(applied.session.highestSeenSeq, seq),
    seen: { ...applied.session.seen, [String(seq)]: fingerprint },
    lastContiguousSeq: seq,
  };
  const drained = drainBuffer(next);
  next = refreshResync(drained.session);
  const conflict = applied.conflict || drained.conflict;
  return result(
    conflict ? 'conflict' : 'applied',
    next,
    conflict ? conflictDiagnostic : undefined,
  );
}

export function reduceMessageEvent(
  state: MessageState,
  event: unknown,
): MessageState {
  return applyMessageEvent(state, event).state;
}

export const reduce = reduceMessageEvent;

export function replayMessageEvents(
  state: MessageState,
  events: Iterable<unknown>,
): MessageState {
  let current = state;
  for (const event of events) current = reduceMessageEvent(current, event);
  return current;
}

export const replay = replayMessageEvents;

/**
 * Snapshot in-memory: state JSON-serialize duoc, khong gom buffer chua
 * ap dung. Nhanh khong doi giu nguyen reference.
 */
export function snapshotState(state: MessageState): MessageState {
  if (state.buffered.length === 0) return state;
  return refreshResync({ ...state, buffered: [], bufferedBytes: 0 });
}

export function serializeState(state: MessageState): string {
  return JSON.stringify(snapshotState(state));
}

export function restoreState(input: unknown): MessageState | null {
  let value: unknown = input;
  if (typeof input === 'string') {
    try {
      value = JSON.parse(input) as unknown;
    } catch {
      return null;
    }
  }
  if (
    !isRecord(value) ||
    !isNonEmptyString(value.sessionId) ||
    !Array.isArray(value.messages) ||
    !value.messages.every(validateSnapshotMessage) ||
    !Array.isArray(value.approvals) ||
    typeof value.lastContiguousSeq !== 'number' ||
    !Number.isInteger(value.lastContiguousSeq) ||
    value.lastContiguousSeq < 0 ||
    typeof value.highestSeenSeq !== 'number' ||
    !Number.isInteger(value.highestSeenSeq) ||
    value.highestSeenSeq < value.lastContiguousSeq ||
    !isRecord(value.seen) ||
    !Object.values(value.seen).every((v) => typeof v === 'string')
  ) {
    return null;
  }
  const bufferLimit = positiveInt(
    value.bufferLimit as number | undefined,
    DEFAULT_BUFFER_LIMIT,
  );
  const bufferMaxBytes = positiveInt(
    value.bufferMaxBytes as number | undefined,
    DEFAULT_BUFFER_MAX_BYTES,
  );
  const maxGapSeq = positiveInt(
    value.maxGapSeq as number | undefined,
    DEFAULT_MAX_GAP_SEQ,
  );
  return refreshResync({
    sessionId: value.sessionId,
    bufferLimit,
    bufferMaxBytes,
    maxGapSeq,
    messages: normalizeSnapshotMessages(
      value.messages as Message[],
      value.lastContiguousSeq,
    ),
    approvals: cloneValue(value.approvals) as Approval[],
    lastContiguousSeq: value.lastContiguousSeq,
    highestSeenSeq: value.highestSeenSeq,
    needsResync: false,
    buffered: [],
    bufferedBytes: 0,
    seen: { ...(value.seen as Record<string, string>) },
  });
}
