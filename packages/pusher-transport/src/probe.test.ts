import { describe, expect, it } from 'vitest';
import {
  buildProbePayload,
  probeLatencyMs,
  summarizeChecks,
  validateProbePayload,
} from './probe.js';

describe('metadata probe PA-007', () => {
  it('payload hai chiều mang đủ metadata và đối chiếu được', () => {
    const payload = buildProbePayload({
      probeId: 'probe-1',
      seq: 1,
      from: 'web',
      to: 'node',
      kind: 'client-event',
      nonce: 'nonce-1',
      sentAt: new Date('2026-12-23T00:00:00.000Z'),
    });
    expect(
      validateProbePayload(payload, {
        probeId: 'probe-1',
        seq: 1,
        from: 'web',
        to: 'node',
        kind: 'client-event',
      }),
    ).toEqual([]);
    expect(probeLatencyMs(payload, new Date('2026-12-23T00:00:00.250Z'))).toBe(
      250,
    );
  });

  it('phát hiện metadata thiếu, sai vai trò và seq không nguyên', () => {
    const problems = validateProbePayload(
      { probeId: 'p', seq: 1.5, from: 'node' },
      { from: 'web' },
    );
    expect(problems.join(' ')).toContain('thiếu metadata');
    expect(problems.join(' ')).toContain('from');
    expect(problems.join(' ')).toContain('seq');
  });

  it('tổng kết check chỉ PASS khi mọi check đạt', () => {
    expect(
      summarizeChecks([
        { name: 'a', passed: true, detail: '' },
        { name: 'b', passed: false, detail: '' },
      ]),
    ).toEqual({ passed: false, passedCount: 1, totalCount: 2 });
    expect(summarizeChecks([]).passed).toBe(false);
  });
});
