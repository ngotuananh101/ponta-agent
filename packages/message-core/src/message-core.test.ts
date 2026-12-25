import { describe, expect, it } from 'vitest';
import {
  applyMessageEvent,
  createInitialState,
  DEFAULT_BUFFER_LIMIT,
  DEFAULT_BUFFER_MAX_BYTES,
  DEFAULT_MAX_GAP_SEQ,
  type MessageEvent,
  type MessageState,
  reduce,
  reduceMessageEvent,
  replay,
  replayMessageEvents,
  restoreState,
  serializeState,
  snapshotState,
} from './index.js';

const S = 'session-1';

function getSession(state: MessageState, _sessionId?: string) {
  return state;
}

function delta(seq: number, text: string, sessionId = S): MessageEvent {
  return {
    type: 'block.delta',
    sessionId,
    seq,
    messageId: 'm1',
    blockId: 'b1',
    blockKind: 'text',
    delta: text,
  };
}

function textOf(state: MessageState, sessionId = S): string {
  const block = getSession(state, sessionId)?.messages[0]?.blocks[0];
  return block && 'text' in block ? block.text : '';
}

describe('streaming delta va final', () => {
  it('ghep delta thanh message, final thay the ban streaming', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'message.started',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      role: 'assistant',
    });
    state = reduceMessageEvent(state, delta(2, 'Hel'));
    state = reduceMessageEvent(state, delta(3, 'lo ban nhap'));
    expect(textOf(state)).toBe('Hello ban nhap');
    expect(getSession(state, S)?.messages[0]?.status).toBe('streaming');

    state = reduceMessageEvent(state, {
      type: 'message.finalized',
      sessionId: S,
      seq: 4,
      messageId: 'm1',
      stopReason: 'end_turn',
      blocks: [{ id: 'b1', kind: 'text', text: 'Hello world' }],
    });
    const message = getSession(state, S)?.messages[0];
    expect(message?.status).toBe('completed');
    expect(message?.stopReason).toBe('end_turn');
    expect(textOf(state)).toBe('Hello world');
  });

  it('final bo block streaming khong co trong ban cuoi', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'giu lai'));
    state = reduceMessageEvent(state, {
      type: 'block.delta',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      blockId: 'b-tam',
      blockKind: 'text',
      delta: 'tam thoi',
    });
    state = reduceMessageEvent(state, {
      type: 'message.finalized',
      sessionId: S,
      seq: 3,
      messageId: 'm1',
      blocks: [{ id: 'b1', kind: 'text', text: 'giu lai' }],
    });
    expect(getSession(state, S)?.messages[0]?.blocks).toHaveLength(1);
  });

  it('delta den sau final va final thu hai khong ghi de, seq van tien', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'abc'));
    state = reduceMessageEvent(state, {
      type: 'message.finalized',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      blocks: [{ id: 'b1', kind: 'text', text: 'abc' }],
    });
    state = reduceMessageEvent(state, delta(3, 'XYZ'));
    state = reduceMessageEvent(state, {
      type: 'message.finalized',
      sessionId: S,
      seq: 4,
      messageId: 'm1',
      blocks: [{ id: 'b1', kind: 'text', text: 'khac' }],
    });
    expect(textOf(state)).toBe('abc');
    expect(getSession(state, S)?.lastContiguousSeq).toBe(4);
  });

  it('block code, refusal va error giu dung loai', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'block.delta',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      blockId: 'code1',
      blockKind: 'code',
      language: 'ts',
      delta: 'const a = 1;',
    });
    state = reduceMessageEvent(state, {
      type: 'message.finalized',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      blocks: [
        { id: 'code1', kind: 'code', language: 'ts', text: 'const a = 1;' },
        { id: 'r1', kind: 'refusal', text: 'Khong tiet lo.' },
        { id: 'e1', kind: 'error', code: 'api_error', text: 'Loi 403' },
      ],
    });
    const blocks = getSession(state, S)?.messages[0]?.blocks ?? [];
    expect(blocks.map((b) => b.kind)).toEqual(['code', 'refusal', 'error']);
  });
});

describe('tool song song va ket qua khong theo thu tu', () => {
  it('giu thu tu tool, ghep input JSON tung phan, ket qua dao thu tu van dung tool', () => {
    let state = createInitialState(S);
    const events: MessageEvent[] = [
      {
        type: 'tool.started',
        sessionId: S,
        seq: 1,
        messageId: 'm1',
        toolUseId: 't-a',
        name: 'Read',
      },
      {
        type: 'tool.started',
        sessionId: S,
        seq: 2,
        messageId: 'm1',
        toolUseId: 't-b',
        name: 'Grep',
        parentToolUseId: 't-a',
      },
      {
        type: 'tool.input-delta',
        sessionId: S,
        seq: 3,
        messageId: 'm1',
        toolUseId: 't-a',
        delta: '{"file_',
      },
      {
        type: 'tool.input-delta',
        sessionId: S,
        seq: 4,
        messageId: 'm1',
        toolUseId: 't-b',
        delta: '{"pattern":"x"}',
      },
      {
        type: 'tool.input-delta',
        sessionId: S,
        seq: 5,
        messageId: 'm1',
        toolUseId: 't-a',
        delta: 'path":"a.txt"}',
      },
      {
        type: 'tool.completed',
        sessionId: S,
        seq: 6,
        messageId: 'm1',
        toolUseId: 't-b',
        output: 'ket qua B',
      },
      {
        type: 'tool.completed',
        sessionId: S,
        seq: 7,
        messageId: 'm1',
        toolUseId: 't-a',
        output: 'ket qua A',
      },
    ];
    state = replayMessageEvents(state, events);
    const blocks = getSession(state, S)?.messages[0]?.blocks ?? [];
    expect(blocks.map((b) => b.id)).toEqual([
      't-a',
      'tool-result:t-a',
      't-b',
      'tool-result:t-b',
    ]);
    const a = blocks[0];
    const b = blocks[2];
    if (a?.kind !== 'tool_use' || b?.kind !== 'tool_use')
      throw new Error('sai loai block');
    expect(a.input).toEqual({ file_path: 'a.txt' });
    expect(b.input).toEqual({ pattern: 'x' });
    expect(b.parentToolUseId).toBe('t-a');
    expect(blocks[1]).toMatchObject({
      kind: 'tool_result',
      toolUseId: 't-a',
      output: 'ket qua A',
    });
    expect(blocks[3]).toMatchObject({
      kind: 'tool_result',
      toolUseId: 't-b',
      output: 'ket qua B',
    });
    expect(a.status).toBe('completed');
  });

  it('tool.completed den truoc tool.started van giu ket qua, started bo sung ten', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'xong truoc',
      isError: true,
    });
    state = reduceMessageEvent(state, {
      type: 'tool.started',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
      name: 'Write',
      input: { file_path: 'x' },
    });
    const block = getSession(state, S)?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.name).toBe('Write');
    expect(getSession(state, S)?.messages[0]?.blocks[1]).toMatchObject({
      kind: 'tool_result',
      output: 'xong truoc',
    });
    expect(block.status).toBe('failed');
    expect(block.input).toEqual({ file_path: 'x' });
  });

  it('input JSON chua hoan chinh thi chua parse, giu inputText', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.started',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      name: 'Read',
    });
    state = reduceMessageEvent(state, {
      type: 'tool.input-delta',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
      delta: '{"file_',
    });
    const block = getSession(state, S)?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.input).toBeUndefined();
    expect(block.inputText).toBe('{"file_');
  });
});

describe('trang thai duyet', () => {
  it('pending -> approved, quyet dinh thu hai khong ghi de', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'approval.requested',
      sessionId: S,
      seq: 1,
      approvalId: 'ap1',
      toolUseId: 't1',
      title: 'Ghi file',
    });
    expect(getSession(state, S)?.approvals[0]?.status).toBe('pending');
    state = reduceMessageEvent(state, {
      type: 'approval.resolved',
      sessionId: S,
      seq: 2,
      approvalId: 'ap1',
      decision: 'approved',
    });
    state = reduceMessageEvent(state, {
      type: 'approval.resolved',
      sessionId: S,
      seq: 3,
      approvalId: 'ap1',
      decision: 'rejected',
    });
    expect(getSession(state, S)?.approvals[0]?.status).toBe('approved');
  });

  it('resolved khi chua co requested la chuyen khong hop le, bi bo qua', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'approval.resolved',
      sessionId: S,
      seq: 1,
      approvalId: 'ap1',
      decision: 'rejected',
    });
    expect(getSession(state, S)?.approvals).toHaveLength(0);
    state = reduceMessageEvent(state, {
      type: 'approval.requested',
      sessionId: S,
      seq: 2,
      approvalId: 'ap1',
      title: 'Ghi file',
    });
    expect(getSession(state, S)?.approvals[0]?.status).toBe('pending');
  });

  it.each(['approved', 'rejected', 'expired', 'cancelled'] as const)(
    'pending -> %s hop le, sau do moi chuyen tiep deu khong hop le',
    (decision) => {
      let state = createInitialState(S);
      state = reduceMessageEvent(state, {
        type: 'approval.requested',
        sessionId: S,
        seq: 1,
        approvalId: 'ap1',
        title: 'Ghi file',
      });
      state = reduceMessageEvent(state, {
        type: 'approval.resolved',
        sessionId: S,
        seq: 2,
        approvalId: 'ap1',
        decision,
      });
      expect(getSession(state, S)?.approvals[0]?.status).toBe(decision);
      state = reduceMessageEvent(state, {
        type: 'approval.requested',
        sessionId: S,
        seq: 3,
        approvalId: 'ap1',
        title: 'Lai',
      });
      state = reduceMessageEvent(state, {
        type: 'approval.resolved',
        sessionId: S,
        seq: 4,
        approvalId: 'ap1',
        decision: decision === 'approved' ? 'rejected' : 'approved',
      });
      const approval = getSession(state, S)?.approvals[0];
      expect(approval?.status).toBe(decision);
      expect(approval?.title).toBe('Ghi file');
    },
  );

  it('replay approval requested/resolved khong kich hoat lai', () => {
    const events: MessageEvent[] = [
      {
        type: 'approval.requested',
        sessionId: S,
        seq: 1,
        approvalId: 'ap1',
        title: 'Ghi file',
      },
      {
        type: 'approval.resolved',
        sessionId: S,
        seq: 2,
        approvalId: 'ap1',
        decision: 'approved',
      },
    ];
    const once = replayMessageEvents(createInitialState(S), events);
    const replayed = replayMessageEvents(once, events);
    expect(replayed).toBe(once);
    expect(getSession(replayed, S)?.approvals).toHaveLength(1);
    expect(getSession(replayed, S)?.approvals[0]?.status).toBe('approved');
  });
});

describe('idempotent theo (sessionId, seq)', () => {
  it('replay cung (sessionId, seq) cung noi dung la duplicate, state khong doi', () => {
    const first = applyMessageEvent(createInitialState(S), delta(1, 'a'));
    const replay = applyMessageEvent(first.state, delta(1, 'a'));
    expect(replay.status).toBe('duplicate');
    expect(replay.state).toBe(first.state);
    expect(textOf(replay.state)).toBe('a');
  });

  it('cung (sessionId, seq) khac noi dung la conflict, khong ghi de', () => {
    const first = applyMessageEvent(createInitialState(S), delta(1, 'goc'));
    const conflict = applyMessageEvent(first.state, delta(1, 'bi sua'));
    expect(conflict.status).toBe('conflict');
    expect(conflict.state).toBe(first.state);
    expect(textOf(conflict.state)).toBe('goc');
  });

  it('hai session doc lap, event khac session bi session_mismatch khong mutate', () => {
    const one = reduce(
      createInitialState('session-1'),
      delta(1, 'mot', 'session-1'),
    );
    const two = reduce(
      createInitialState('session-2'),
      delta(1, 'hai', 'session-2'),
    );
    expect(textOf(one)).toBe('mot');
    expect(textOf(two)).toBe('hai');
    const mismatch = applyMessageEvent(
      one,
      delta(2, 'sai session', 'session-2'),
    );
    expect(mismatch.status).toBe('invalid');
    expect(mismatch.diagnostic?.code).toBe('session_mismatch');
    expect(mismatch.state).toBe(one);
    expect(one.lastContiguousSeq).toBe(1);
  });

  it('khong dedupe theo noi dung: cung delta o seq khac van cong don', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'a'));
    state = reduceMessageEvent(state, delta(2, 'a'));
    expect(textOf(state)).toBe('aa');
  });

  it('khong dedupe theo ID don le: cung blockId o seq khac van cong don', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'x'));
    const second = applyMessageEvent(state, delta(2, 'y'));
    expect(second.status).toBe('applied');
    expect(textOf(second.state)).toBe('xy');
  });

  it('replay toan bo chuoi khong kich hoat lai hanh dong', () => {
    const events: MessageEvent[] = [
      delta(1, 'xin chao'),
      {
        type: 'approval.requested',
        sessionId: S,
        seq: 2,
        approvalId: 'ap1',
        title: 'Ghi file',
      },
      {
        type: 'approval.resolved',
        sessionId: S,
        seq: 3,
        approvalId: 'ap1',
        decision: 'approved',
      },
      {
        type: 'tool.started',
        sessionId: S,
        seq: 4,
        messageId: 'm1',
        toolUseId: 't1',
        name: 'Write',
      },
      {
        type: 'tool.completed',
        sessionId: S,
        seq: 5,
        messageId: 'm1',
        toolUseId: 't1',
        output: 'ok',
      },
    ];
    const once = replayMessageEvents(createInitialState(S), events);
    const twice = replayMessageEvents(once, events);
    expect(twice).toBe(once);
    expect(getSession(twice, S)?.approvals[0]?.status).toBe('approved');
    expect(getSession(twice, S)?.messages[0]?.blocks).toHaveLength(3);
  });
});

describe('lastContiguousSeq, buffer va resync', () => {
  it('event den som duoc buffer, lap khoang trong thi ap dung theo seq', () => {
    let state = createInitialState(S);
    const early = applyMessageEvent(state, delta(2, 'B'));
    expect(early.status).toBe('buffered');
    state = early.state;
    expect(textOf(state)).toBe('');
    expect(getSession(state, S)?.lastContiguousSeq).toBe(0);
    expect(getSession(state, S)?.needsResync).toBe(true);

    const fill = applyMessageEvent(state, delta(1, 'A'));
    expect(fill.status).toBe('applied');
    state = fill.state;
    expect(textOf(state)).toBe('AB');
    expect(getSession(state, S)?.lastContiguousSeq).toBe(2);
    expect(getSession(state, S)?.needsResync).toBe(false);
    expect(getSession(state, S)?.buffered).toHaveLength(0);
  });

  it('conflict trong buffer khong ghi de ban da buffer', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(2, 'B-goc'));
    const conflict = applyMessageEvent(state, delta(2, 'B-sua'));
    expect(conflict.status).toBe('conflict');
    state = reduceMessageEvent(conflict.state, delta(1, 'A'));
    expect(textOf(state)).toBe('AB-goc');
  });

  it('mac dinh buffer 256 event, 1MiB, gap seq toi da 1024', () => {
    expect(DEFAULT_BUFFER_LIMIT).toBe(256);
    expect(DEFAULT_BUFFER_MAX_BYTES).toBe(1024 * 1024);
    expect(DEFAULT_MAX_GAP_SEQ).toBe(1024);
    const state = createInitialState(S);
    expect(state.bufferLimit).toBe(256);
    expect(state.bufferMaxBytes).toBe(1024 * 1024);
    expect(state.maxGapSeq).toBe(1024);
  });

  it('buffer tran event: resync_required, khong mutate/advance, duplicate khong ton quota', () => {
    let state = createInitialState(S, { bufferLimit: 2 });
    state = reduceMessageEvent(state, delta(3, 'C'));
    state = reduceMessageEvent(state, delta(4, 'D'));
    const duplicate = applyMessageEvent(state, delta(3, 'C'));
    expect(duplicate.status).toBe('duplicate');
    expect(duplicate.state).toBe(state);
    const overflow = applyMessageEvent(state, delta(5, 'E'));
    expect(overflow.status).toBe('overflow');
    expect(overflow.diagnostic?.code).toBe('resync_required');
    expect(overflow.state).toBe(state);
    expect(state.buffered).toHaveLength(2);
    expect(state.lastContiguousSeq).toBe(0);

    state = reduceMessageEvent(state, delta(1, 'A'));
    state = reduceMessageEvent(state, delta(2, 'B'));
    expect(textOf(state)).toBe('ABCD');
    expect(state.lastContiguousSeq).toBe(4);
    state = reduceMessageEvent(state, delta(5, 'E'));
    expect(textOf(state)).toBe('ABCDE');
    expect(state.needsResync).toBe(false);
  });

  it('override maxGapSeq va bufferMaxBytes khi createInitialState', () => {
    const gapState = createInitialState(S, { maxGapSeq: 2 });
    const tooFar = applyMessageEvent(gapState, delta(4, 'D'));
    expect(tooFar.status).toBe('overflow');
    expect(tooFar.diagnostic?.code).toBe('resync_required');
    expect(tooFar.state).toBe(gapState);
    const within = applyMessageEvent(gapState, delta(3, 'C'));
    expect(within.status).toBe('buffered');

    const byteState = createInitialState(S, { bufferMaxBytes: 10 });
    const tooBig = applyMessageEvent(byteState, delta(2, 'B'));
    expect(tooBig.status).toBe('overflow');
    expect(tooBig.diagnostic?.code).toBe('resync_required');
    expect(tooBig.state).toBe(byteState);
    expect(byteState.buffered).toHaveLength(0);
  });

  it('snapshot moi thay transcript, dat lastContiguousSeq va xa buffer lien tuc', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'cu'));
    state = reduceMessageEvent(state, delta(4, 'D'));
    expect(getSession(state, S)?.needsResync).toBe(true);
    state = reduceMessageEvent(state, {
      type: 'snapshot',
      sessionId: S,
      seq: 3,
      messages: [
        {
          id: 'm1',
          firstSeq: 1,
          role: 'assistant',
          status: 'streaming',
          blocks: [
            { id: 'b1', blockIndex: 0, firstSeq: 1, kind: 'text', text: 'ABC' },
          ],
        },
      ],
      approvals: [],
    });
    expect(textOf(state)).toBe('ABCD');
    expect(getSession(state, S)?.lastContiguousSeq).toBe(4);
    expect(getSession(state, S)?.needsResync).toBe(false);
  });

  it('snapshot cu hoac bang seq hien tai khong ghi de', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'A'));
    state = reduceMessageEvent(state, delta(2, 'B'));
    const stale = applyMessageEvent(state, {
      type: 'snapshot',
      sessionId: S,
      seq: 1,
      messages: [
        {
          id: 'm1',
          firstSeq: 1,
          role: 'assistant',
          status: 'completed',
          blocks: [
            { id: 'b1', blockIndex: 0, firstSeq: 1, kind: 'text', text: 'cu' },
          ],
        },
      ],
      approvals: [],
    });
    expect(stale.status).toBe('conflict');
    expect(textOf(stale.state)).toBe('AB');
    const equal = applyMessageEvent(state, {
      type: 'snapshot',
      sessionId: S,
      seq: 2,
      messages: [
        {
          id: 'm1',
          firstSeq: 1,
          role: 'assistant',
          status: 'completed',
          blocks: [
            {
              id: 'b1',
              blockIndex: 0,
              firstSeq: 1,
              kind: 'text',
              text: 'khac',
            },
          ],
        },
      ],
      approvals: [],
    });
    expect(equal.status).toBe('conflict');
    expect(textOf(equal.state)).toBe('AB');
  });
});

describe('event la va du lieu thieu', () => {
  it('unknown event type bi tu choi ro rang, khong advance seq, khong vao buffer', () => {
    const state = createInitialState(S);
    const unknown = applyMessageEvent(state, {
      type: 'tuong.lai',
      sessionId: S,
      seq: 5,
      payload: { x: 1 },
    });
    expect(unknown.status).toBe('invalid');
    expect(unknown.diagnostic).toMatchObject({
      code: 'unknown_type',
      type: 'tuong.lai',
      seq: 5,
    });
    expect(unknown.state).toBe(state);
    expect(state.lastContiguousSeq).toBe(0);
    expect(state.buffered).toHaveLength(0);
    const next = applyMessageEvent(state, delta(1, 'ok'));
    expect(next.status).toBe('applied');
    expect(textOf(next.state)).toBe('ok');
  });

  it('envelope hong invalid, diagnostic tach khoi state, khong throw', () => {
    const state = createInitialState(S);
    for (const bad of [
      null,
      'x',
      42,
      [],
      {},
      { sessionId: S },
      { sessionId: S, seq: 0, type: 'block.delta' },
      { sessionId: S, seq: 1.5, type: 'block.delta' },
      { sessionId: '', seq: 1, type: 'block.delta' },
    ]) {
      const result = applyMessageEvent(state, bad);
      expect(result.status).toBe('invalid');
      expect(result.diagnostic?.code).toBe('invalid_envelope');
      expect(result.state).toBe(state);
    }
    expect(state).not.toHaveProperty('diagnostic');
  });

  it('payload thieu/sai truong invalid, khong advance seq, seq dung sau van ap dung', () => {
    const state = createInitialState(S);
    const bad = applyMessageEvent(state, {
      type: 'block.delta',
      sessionId: S,
      seq: 1,
    });
    expect(bad.status).toBe('invalid');
    expect(bad.diagnostic).toMatchObject({
      code: 'invalid_payload',
      field: 'messageId',
    });
    expect(bad.state).toBe(state);
    const badDecision = applyMessageEvent(state, {
      type: 'approval.resolved',
      sessionId: S,
      seq: 1,
      approvalId: 'ap1',
      decision: 'maybe',
    });
    expect(badDecision.status).toBe('invalid');
    expect(badDecision.diagnostic?.field).toBe('decision');
    const next = applyMessageEvent(state, delta(1, 'ok'));
    expect(next.status).toBe('applied');
    expect(textOf(next.state)).toBe('ok');
  });

  it('reducer khong sua state dau vao', () => {
    const before = replayMessageEvents(createInitialState(S), [delta(1, 'A')]);
    const snapshot = JSON.stringify(before);
    reduceMessageEvent(before, delta(2, 'B'));
    expect(JSON.stringify(before)).toBe(snapshot);
  });
});

describe('tool result den truoc start (placeholder theo toolUseId)', () => {
  it('completed khong co messageId tao placeholder trong session, start muon merge khong ghi de result', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 1,
      toolUseId: 't1',
      output: 'ket qua som',
      parentToolUseId: 't-parent',
    });
    let session = getSession(state, S);
    expect(session?.messages).toHaveLength(1);
    let block = session?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.name).toBeNull();
    expect(block.status).toBe('completed');
    expect(block.parentToolUseId).toBe('t-parent');

    state = reduceMessageEvent(state, {
      type: 'tool.started',
      sessionId: S,
      seq: 2,
      messageId: 'm-that',
      toolUseId: 't1',
      name: 'Read',
      input: { file_path: 'a.txt' },
    });
    session = getSession(state, S);
    // placeholder duoc chuyen vao message that, khong con message tam
    expect(session?.messages.map((m) => m.id)).toEqual(['m-that']);
    block = session?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.name).toBe('Read');
    expect(session?.messages[0]?.blocks[1]).toMatchObject({
      kind: 'tool_result',
      output: 'ket qua som',
    });
    expect(block.status).toBe('completed');
    expect(block.parentToolUseId).toBe('t-parent');
    expect(block.input).toEqual({ file_path: 'a.txt' });
  });

  it('start muon thieu metadata thi placeholder van giu result va parent', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'loi',
      isError: true,
      parentToolUseId: 'tp',
    });
    state = reduceMessageEvent(state, {
      type: 'tool.started',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
      name: 'Write',
    });
    const block = getSession(state, S)?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.status).toBe('failed');
    expect(getSession(state, S)?.messages[0]?.blocks[1]).toMatchObject({
      kind: 'tool_result',
      output: 'loi',
    });
    expect(block.parentToolUseId).toBe('tp');
  });

  it('duplicate terminal cung noi dung o seq moi la idempotent, khong doi transcript', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'ok',
    });
    const before = JSON.stringify(getSession(state, S)?.messages);
    const dup = applyMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'ok',
    });
    expect(dup.status).toBe('applied');
    expect(JSON.stringify(getSession(dup.state, S)?.messages)).toBe(before);
    expect(getSession(dup.state, S)?.lastContiguousSeq).toBe(2);
  });

  it('terminal conflict khac output bao conflict, khong ghi de, seq van tien', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'goc',
    });
    const conflict = applyMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'khac',
    });
    expect(conflict.status).toBe('conflict');
    const block = getSession(conflict.state, S)?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(getSession(conflict.state, S)?.messages[0]?.blocks[1]).toMatchObject(
      { kind: 'tool_result', output: 'goc' },
    );
    expect(getSession(conflict.state, S)?.lastContiguousSeq).toBe(2);
    // chuoi khong ket: seq tiep theo van ap dung
    const next = applyMessageEvent(conflict.state, delta(3, 'tiep'));
    expect(next.status).toBe('applied');
  });

  it('terminal conflict khac isError cung bao conflict', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'x',
    });
    const conflict = applyMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'x',
      isError: true,
    });
    expect(conflict.status).toBe('conflict');
    const block = getSession(conflict.state, S)?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.status).toBe('completed');
  });

  it('final khong xoa result cua tool da terminal du final thieu output hoac bo block', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.completed',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'giu lai',
    });
    state = reduceMessageEvent(state, {
      type: 'message.finalized',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      blocks: [{ id: 'b1', kind: 'text', text: 'xong' }],
    });
    const blocks = getSession(state, S)?.messages[0]?.blocks ?? [];
    const tool = blocks.find((b) => b.id === 't1');
    if (tool?.kind !== 'tool_use') throw new Error('mat tool block');
    expect(tool.status).toBe('completed');
    expect(blocks.find((b) => b.kind === 'tool_result')).toMatchObject({
      output: 'giu lai',
    });
  });
});

describe('snapshot in-memory va restore', () => {
  const events: MessageEvent[] = [
    delta(1, 'xin chao'),
    {
      type: 'tool.started',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
      name: 'Read',
      input: { file_path: 'a.txt' },
    },
    {
      type: 'tool.completed',
      sessionId: S,
      seq: 3,
      messageId: 'm1',
      toolUseId: 't1',
      output: 'noi dung',
    },
    {
      type: 'approval.requested',
      sessionId: S,
      seq: 4,
      approvalId: 'ap1',
      toolUseId: 't1',
      title: 'Ghi file',
    },
    {
      type: 'approval.resolved',
      sessionId: S,
      seq: 5,
      approvalId: 'ap1',
      decision: 'approved',
    },
  ];

  it('state serialize duoc bang JSON, snapshot khong gom buffer chua ap dung', () => {
    let state = replayMessageEvents(createInitialState(S), events);
    state = reduceMessageEvent(state, delta(7, 'som'));
    expect(getSession(state, S)?.buffered).toHaveLength(1);
    const snap = snapshotState(state);
    expect(getSession(snap, S)?.buffered).toHaveLength(0);
    expect(getSession(snap, S)?.lastContiguousSeq).toBe(5);
    expect(getSession(snap, S)?.needsResync).toBe(true);
    const json = serializeState(state);
    expect(typeof json).toBe('string');
    expect(JSON.parse(json)).toEqual(snap);
  });

  it('restore roi ap event tiep cho cung ket qua nhu khong restore', () => {
    const state = replayMessageEvents(createInitialState(S), events);
    const restored = restoreState(serializeState(state));
    if (!restored) throw new Error('restore that bai');
    const next = delta(6, ' tiep');
    expect(reduceMessageEvent(restored, next)).toEqual(
      reduceMessageEvent(state, next),
    );
    // bao toan session/seq/message/tool/approval
    const session = getSession(restored, S);
    expect(session?.lastContiguousSeq).toBe(5);
    expect(session?.messages[0]?.blocks.map((b) => b.kind)).toEqual([
      'text',
      'tool_use',
      'tool_result',
    ]);
    expect(session?.approvals[0]?.status).toBe('approved');
  });

  it('replay sau restore van idempotent va conflict van bi phat hien', () => {
    const state = replayMessageEvents(createInitialState(S), events);
    const restored = restoreState(serializeState(state));
    if (!restored) throw new Error('restore that bai');
    expect(replayMessageEvents(restored, events)).toBe(restored);
    const conflict = applyMessageEvent(restored, delta(1, 'bi sua'));
    expect(conflict.status).toBe('conflict');
    expect(textOf(conflict.state)).toBe('xin chao');
  });

  it('restore du lieu hong tra null, khong crash', () => {
    for (const bad of [
      null,
      42,
      'khong phai json',
      '{}',
      '{"sessions":1}',
      [],
    ]) {
      expect(restoreState(bad)).toBeNull();
    }
  });
});

describe('structured blocks', () => {
  it('ordered blocks text/tool_use/tool_result/unknown, identity on dinh qua final', () => {
    let state = createInitialState(S);
    const events: MessageEvent[] = [
      delta(1, 'truoc '),
      {
        type: 'block.unknown',
        sessionId: S,
        seq: 2,
        messageId: 'm1',
        blockId: 'u1',
        raw: { loai: 'la', giaTri: [1, 2] },
      },
      {
        type: 'tool.started',
        sessionId: S,
        seq: 3,
        messageId: 'm1',
        toolUseId: 't1',
        name: 'Read',
      },
      {
        type: 'tool.completed',
        sessionId: S,
        seq: 4,
        messageId: 'm1',
        toolUseId: 't1',
        output: 'ok',
      },
      {
        type: 'message.finalized',
        sessionId: S,
        seq: 5,
        messageId: 'm1',
        blocks: [
          { id: 'b1', kind: 'text', text: 'truoc sau' },
          { id: 't1', kind: 'tool_use', name: 'Read' },
        ],
      },
    ];
    state = replayMessageEvents(state, events);
    const blocks = getSession(state, S)?.messages[0]?.blocks ?? [];
    expect(blocks.map((b) => b.kind)).toEqual([
      'text',
      'unknown',
      'tool_use',
      'tool_result',
    ]);
    expect(blocks.map((b) => b.id)).toEqual([
      'b1',
      'u1',
      't1',
      'tool-result:t1',
    ]);
    expect(blocks.find((b) => b.kind === 'unknown')).toMatchObject({
      id: 'u1',
      kind: 'unknown',
      raw: { loai: 'la', giaTri: [1, 2] },
    });
  });

  it('unknown trong final duoc giu nguyen, final trung identity thi ban dau thang', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'block.unknown',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      blockId: 'u1',
      raw: { goc: true },
    });
    state = reduceMessageEvent(state, {
      type: 'message.finalized',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      blocks: [
        { id: 'u1', kind: 'unknown', raw: { biSua: true } },
        { id: 'u1', kind: 'unknown', raw: { trung: true } },
        { id: 'b1', kind: 'text', text: 'xong' },
        { id: 'b1', kind: 'text', text: 'trung identity' },
      ],
    });
    const blocks = getSession(state, S)?.messages[0]?.blocks ?? [];
    expect(blocks.map((b) => b.id)).toEqual(['u1', 'b1']);
    expect(blocks[0]).toMatchObject({ kind: 'unknown', raw: { goc: true } });
    expect(blocks[1]).toMatchObject({ kind: 'text', text: 'xong' });
  });

  it('tool JSON fragment chi parse khi complete', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.started',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      name: 'Read',
    });
    state = reduceMessageEvent(state, {
      type: 'tool.input-delta',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
      delta: '{"file_path":"a.txt"}',
    });
    let block = getSession(state, S)?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.input).toBeUndefined();
    state = reduceMessageEvent(state, {
      type: 'tool.input-completed',
      sessionId: S,
      seq: 3,
      messageId: 'm1',
      toolUseId: 't1',
    });
    block = getSession(state, S)?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.input).toEqual({ file_path: 'a.txt' });
    expect(block.inputComplete).toBe(true);
  });

  it('JSON hong khi complete thi danh dau loi, giu fragment', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, {
      type: 'tool.input-delta',
      sessionId: S,
      seq: 1,
      messageId: 'm1',
      toolUseId: 't1',
      delta: '{hong',
    });
    state = reduceMessageEvent(state, {
      type: 'tool.input-completed',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      toolUseId: 't1',
    });
    const block = getSession(state, S)?.messages[0]?.blocks[0];
    if (block?.kind !== 'tool_use') throw new Error('sai loai block');
    expect(block.input).toBeUndefined();
    expect(block.inputParseError).toBe(true);
    expect(block.inputText).toBe('{hong');
  });
});

describe('streaming lifecycle va loi', () => {
  it('failed giu partial, sanitize secret khoi error', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'phan da stream'));
    state = reduceMessageEvent(state, {
      type: 'message.error',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      blockId: 'e1',
      code: 'api_error',
      text: 'API Error 403 api_key=sk-secretvalue123456 Bearer abcdefghijklmnop token: xyzsecret',
    });
    const message = getSession(state, S)?.messages[0];
    expect(message?.status).toBe('failed');
    expect(message?.blocks[0]).toMatchObject({
      kind: 'text',
      text: 'phan da stream',
    });
    const serialized = JSON.stringify(message);
    expect(serialized).not.toContain('sk-secretvalue123456');
    expect(serialized).not.toContain('abcdefghijklmnop');
    expect(serialized).not.toContain('xyzsecret');
    expect(serialized).toContain('[redacted]');
  });

  it('cancelled giu partial, terminal khong hoi sinh va conflict bao loi', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'dang viet'));
    state = reduceMessageEvent(state, {
      type: 'message.cancelled',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
    });
    expect(getSession(state, S)?.messages[0]?.status).toBe('cancelled');
    expect(textOf(state)).toBe('dang viet');
    const revive = applyMessageEvent(state, {
      type: 'message.finalized',
      sessionId: S,
      seq: 3,
      messageId: 'm1',
      blocks: [{ id: 'b1', kind: 'text', text: 'hoi sinh' }],
    });
    expect(revive.status).toBe('conflict');
    expect(getSession(revive.state, S)?.messages[0]?.status).toBe('cancelled');
    expect(textOf(revive.state)).toBe('dang viet');
    expect(getSession(revive.state, S)?.lastContiguousSeq).toBe(3);
  });

  it('completed roi cancel/error la conflict, final giong het la idempotent', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'abc'));
    const final: MessageEvent = {
      type: 'message.finalized',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      blocks: [{ id: 'b1', kind: 'text', text: 'abc' }],
    };
    state = reduceMessageEvent(state, final);
    expect(getSession(state, S)?.messages[0]?.status).toBe('completed');
    const again = applyMessageEvent(state, { ...final, seq: 3 });
    expect(again.status).toBe('applied');
    const cancel = applyMessageEvent(again.state, {
      type: 'message.cancelled',
      sessionId: S,
      seq: 4,
      messageId: 'm1',
    });
    expect(cancel.status).toBe('conflict');
    expect(getSession(cancel.state, S)?.messages[0]?.status).toBe('completed');
  });

  it('disconnect khong tu failed, stream tiep tuc duoc', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'A'));
    const disconnected = applyMessageEvent(state, {
      type: 'session.disconnected',
      sessionId: S,
      seq: 2,
    });
    expect(disconnected.status).toBe('invalid');
    expect(disconnected.state).toBe(state);
    expect(getSession(state, S)?.messages[0]?.status).toBe('streaming');
    state = reduceMessageEvent(state, delta(2, 'B'));
    expect(textOf(state)).toBe('AB');
  });

  it('tool va approval doc lap voi message lifecycle', () => {
    let state = createInitialState(S);
    const events: MessageEvent[] = [
      {
        type: 'tool.started',
        sessionId: S,
        seq: 1,
        messageId: 'm1',
        toolUseId: 't1',
        name: 'Write',
      },
      {
        type: 'approval.requested',
        sessionId: S,
        seq: 2,
        approvalId: 'ap1',
        toolUseId: 't1',
        title: 'Ghi',
      },
      { type: 'message.cancelled', sessionId: S, seq: 3, messageId: 'm1' },
      {
        type: 'approval.resolved',
        sessionId: S,
        seq: 4,
        approvalId: 'ap1',
        decision: 'approved',
      },
      {
        type: 'tool.completed',
        sessionId: S,
        seq: 5,
        messageId: 'm1',
        toolUseId: 't1',
        output: 'ok',
      },
    ];
    state = replayMessageEvents(state, events);
    expect(getSession(state, S)?.messages[0]?.status).toBe('cancelled');
    expect(getSession(state, S)?.approvals[0]?.status).toBe('approved');
    const blocks = getSession(state, S)?.messages[0]?.blocks ?? [];
    expect(blocks.find((b) => b.kind === 'tool_result')).toMatchObject({
      output: 'ok',
    });
  });

  it('retry ngoai core: message moi stream, message failed cu giu nguyen', () => {
    let state = createInitialState(S);
    state = reduceMessageEvent(state, delta(1, 'cu'));
    state = reduceMessageEvent(state, {
      type: 'message.error',
      sessionId: S,
      seq: 2,
      messageId: 'm1',
      blockId: 'e1',
      text: 'loi',
    });
    state = reduceMessageEvent(state, {
      type: 'block.delta',
      sessionId: S,
      seq: 3,
      messageId: 'm2',
      blockId: 'b1',
      blockKind: 'text',
      delta: 'thu lai',
    });
    const messages = getSession(state, S)?.messages ?? [];
    expect(messages.map((m) => [m.id, m.status])).toEqual([
      ['m1', 'failed'],
      ['m2', 'streaming'],
    ]);
  });
});

describe('ordering va structural sharing', () => {
  it('message theo firstSeq, block theo blockIndex, update tai cho khong doi vi tri', () => {
    let state = createInitialState(S);
    const events: MessageEvent[] = [
      {
        type: 'block.delta',
        sessionId: S,
        seq: 1,
        messageId: 'm1',
        blockId: 'b-sau',
        blockKind: 'text',
        blockIndex: 1,
        delta: 'sau',
        timestamp: 9999,
      },
      {
        type: 'block.delta',
        sessionId: S,
        seq: 2,
        messageId: 'm1',
        blockId: 'b-truoc',
        blockKind: 'text',
        blockIndex: 0,
        delta: 'truoc',
        timestamp: 1,
      },
      {
        type: 'block.delta',
        sessionId: S,
        seq: 3,
        messageId: 'm2',
        blockId: 'b1',
        blockKind: 'text',
        delta: 'message hai',
        timestamp: 1,
      },
      {
        type: 'block.delta',
        sessionId: S,
        seq: 4,
        messageId: 'm1',
        blockId: 'b-sau',
        blockKind: 'text',
        delta: ' nua',
        timestamp: 1,
      },
    ];
    state = replay(state, events);
    expect(state.messages.map((m) => m.id)).toEqual(['m1', 'm2']);
    expect(state.messages[0]?.firstSeq).toBe(1);
    expect(state.messages[0]?.timestamp).toBe(9999);
    expect(state.messages[0]?.blocks.map((b) => b.id)).toEqual([
      'b-truoc',
      'b-sau',
    ]);
    const sau = state.messages[0]?.blocks[1];
    expect(sau && 'text' in sau ? sau.text : '').toBe('sau nua');
  });

  it('nhanh khong doi giu reference, nhanh doi co reference moi', () => {
    let state = createInitialState(S);
    state = replay(state, [
      delta(1, 'A'),
      {
        type: 'block.delta',
        sessionId: S,
        seq: 2,
        messageId: 'm2',
        blockId: 'b1',
        blockKind: 'text',
        delta: 'B',
      },
      {
        type: 'approval.requested',
        sessionId: S,
        seq: 3,
        approvalId: 'ap1',
        title: 'Ghi',
      },
    ]);
    const before = state;
    const next = reduce(state, delta(4, '2'));
    expect(next).not.toBe(before);
    expect(next.messages[0]).not.toBe(before.messages[0]);
    expect(next.messages[1]).toBe(before.messages[1]);
    expect(next.approvals).toBe(before.approvals);
    expect(next.approvals[0]).toBe(before.approvals[0]);
    // block khong doi trong message bi doi van giu reference
    const withTwoBlocks = reduce(next, {
      type: 'block.delta',
      sessionId: S,
      seq: 5,
      messageId: 'm1',
      blockId: 'b2',
      blockKind: 'text',
      delta: 'block hai',
    });
    const updated = reduce(withTwoBlocks, delta(6, '3'));
    expect(updated.messages[0]?.blocks[1]).toBe(
      withTwoBlocks.messages[0]?.blocks[1],
    );
    expect(updated.messages[0]?.blocks[0]).not.toBe(
      withTwoBlocks.messages[0]?.blocks[0],
    );
  });

  it('no-op ngu nghia giu reference transcript, duplicate/replay giu nguyen state', () => {
    let state = createInitialState(S);
    state = replay(state, [
      delta(1, 'abc'),
      {
        type: 'message.finalized',
        sessionId: S,
        seq: 2,
        messageId: 'm1',
        blocks: [{ id: 'b1', kind: 'text', text: 'abc' }],
      },
    ]);
    const noop = applyMessageEvent(state, delta(3, 'XYZ'));
    expect(noop.status).toBe('applied');
    expect(noop.state.messages).toBe(state.messages);
    expect(noop.state.approvals).toBe(state.approvals);
    expect(replay(state, [delta(1, 'abc')])).toBe(state);
    expect(snapshotState(state)).toBe(state);
  });
});
