// Benchmark synthetic PA-009: chi ghi nhan so lieu, khong phai tieu chi
// nghiem thu (acceptance la correctness) va khong chay trong CI/test.
import { cpus, totalmem } from 'node:os';
import {
  applyMessageEvent,
  createInitialState,
  replay,
} from '../dist/index.js';

const S = 'bench-session';
const RUNS = 5;

function streamingEvents(count) {
  const events = [];
  for (let i = 1; i <= count; i += 1) {
    events.push({
      type: 'block.delta',
      sessionId: S,
      seq: i,
      messageId: 'm1',
      blockId: 'b1',
      blockKind: 'text',
      delta: 'x',
    });
  }
  return events;
}

function parallelToolEvents(count) {
  const events = [];
  let seq = 0;
  const tools = Math.floor(count / 3);
  for (let i = 0; i < tools; i += 1) {
    events.push({
      type: 'tool.started',
      sessionId: S,
      seq: ++seq,
      messageId: 'm1',
      toolUseId: `t-${i}`,
      name: 'Read',
    });
  }
  for (let i = 0; i < tools; i += 1) {
    events.push({
      type: 'tool.input-delta',
      sessionId: S,
      seq: ++seq,
      messageId: 'm1',
      toolUseId: `t-${i}`,
      delta: `{"file_path":"f${i}.txt"}`,
    });
  }
  for (let i = tools - 1; i >= 0; i -= 1) {
    events.push({
      type: 'tool.completed',
      sessionId: S,
      seq: ++seq,
      messageId: 'm1',
      toolUseId: `t-${i}`,
      output: `ket qua ${i}`,
    });
  }
  return events;
}

function duplicateGapEvents(count) {
  // Nua dau den som theo thu tu dao (gap + buffer), nua sau lap khoang
  // trong, roi replay toan bo (duplicate) trong cung mot lan chay.
  const half = Math.floor(count / 2);
  const events = [];
  for (let i = half; i >= 2; i -= 1) {
    events.push({
      type: 'block.delta',
      sessionId: S,
      seq: i,
      messageId: 'm1',
      blockId: 'b1',
      blockKind: 'text',
      delta: 'y',
    });
  }
  events.push({
    type: 'block.delta',
    sessionId: S,
    seq: 1,
    messageId: 'm1',
    blockId: 'b1',
    blockKind: 'text',
    delta: 'y',
  });
  return events;
}

function percentile(sorted, p) {
  const index = Math.min(
    sorted.length - 1,
    Math.ceil((p / 100) * sorted.length) - 1,
  );
  return sorted[Math.max(0, index)];
}

function bench(name, events, replayDuplicate = false) {
  const durations = [];
  let heapDelta = 0;
  for (let run = 0; run < RUNS; run += 1) {
    const heapBefore = process.memoryUsage().heapUsed;
    const start = performance.now();
    let state = replay(
      createInitialState(S, {
        bufferLimit: events.length,
        maxGapSeq: events.length,
      }),
      events,
    );
    if (replayDuplicate) state = replay(state, events);
    durations.push(performance.now() - start);
    heapDelta = Math.max(
      heapDelta,
      process.memoryUsage().heapUsed - heapBefore,
    );
    if (state.buffered.length !== 0)
      throw new Error('bench con buffer chua drain');
  }
  durations.sort((a, b) => a - b);
  const median = percentile(durations, 50);
  const p95 = percentile(durations, 95);
  const totalEvents = events.length * (replayDuplicate ? 2 : 1);
  return {
    scenario: name,
    events: totalEvents,
    runs: RUNS,
    medianMs: Number(median.toFixed(2)),
    p95Ms: Number(p95.toFixed(2)),
    throughputPerSec: Math.round(totalEvents / (median / 1000)),
    heapDeltaMiB: Number((heapDelta / 1024 / 1024).toFixed(2)),
  };
}

const cpu = cpus()[0];
console.log(
  JSON.stringify(
    {
      node: process.version,
      platform: `${process.platform}/${process.arch}`,
      cpu: cpu ? `${cpu.model} x${cpus().length}` : 'unknown',
      ramGiB: Number((totalmem() / 1024 / 1024 / 1024).toFixed(1)),
      note: 'so lieu ghi nhan, khong phai tieu chi nghiem thu',
    },
    null,
    2,
  ),
);
for (const count of [1000, 5000, 10000]) {
  console.log(
    JSON.stringify(bench(`streaming-delta-${count}`, streamingEvents(count))),
  );
  console.log(
    JSON.stringify(bench(`parallel-tools-${count}`, parallelToolEvents(count))),
  );
  console.log(
    JSON.stringify(
      bench(`duplicate-gap-${count}`, duplicateGapEvents(count), true),
    ),
  );
}
// Cham vao applyMessageEvent de tranh tree-shaking nham lan khi doc code.
void applyMessageEvent;
