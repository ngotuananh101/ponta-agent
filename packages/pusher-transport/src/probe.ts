/**
 * Metadata probe PA-007: sự kiện hai chiều Web <-> Node và sự kiện server
 * đều mang định danh, thứ tự, vai trò gửi/nhận và mốc thời gian để đối
 * chiếu ở đầu nhận. Dữ liệu giả, không chứa nội dung nghiệp vụ hay secret.
 */

export type ProbeRole = 'web' | 'node' | 'server';

export interface ProbePayload {
  probeId: string;
  seq: number;
  from: ProbeRole;
  to: ProbeRole | 'both';
  kind: 'client-event' | 'server-event';
  sentAt: string;
  nonce: string;
}

export const CLIENT_PROBE_EVENT = 'client-pa007-probe';
export const SERVER_PROBE_EVENT = 'pa007-server-probe';

export function buildProbePayload(input: {
  probeId: string;
  seq: number;
  from: ProbeRole;
  to: ProbeRole | 'both';
  kind: ProbePayload['kind'];
  nonce: string;
  sentAt?: Date;
}): ProbePayload {
  return {
    probeId: input.probeId,
    seq: input.seq,
    from: input.from,
    to: input.to,
    kind: input.kind,
    sentAt: (input.sentAt ?? new Date()).toISOString(),
    nonce: input.nonce,
  };
}

/** Đối chiếu metadata nhận được với kỳ vọng; trả danh sách điểm chưa đạt. */
export function validateProbePayload(
  value: unknown,
  expected: Partial<ProbePayload>,
): string[] {
  const problems: string[] = [];
  if (!value || typeof value !== 'object') {
    return ['payload không phải object'];
  }
  const payload = value as Record<string, unknown>;
  for (const field of [
    'probeId',
    'seq',
    'from',
    'to',
    'kind',
    'sentAt',
    'nonce',
  ] as const) {
    if (payload[field] === undefined || payload[field] === '') {
      problems.push(`thiếu metadata ${field}`);
    }
  }
  for (const [field, want] of Object.entries(expected)) {
    if (payload[field] !== want) {
      problems.push(`metadata ${field} không khớp kỳ vọng`);
    }
  }
  if (
    typeof payload.sentAt === 'string' &&
    Number.isNaN(Date.parse(payload.sentAt))
  ) {
    problems.push('metadata sentAt không phải mốc thời gian hợp lệ');
  }
  if (typeof payload.seq !== 'number' || !Number.isInteger(payload.seq)) {
    problems.push('metadata seq không phải số nguyên');
  }
  return problems;
}

/** Độ trễ một chiều theo cùng đồng hồ của harness; null nếu không đo được. */
export function probeLatencyMs(
  payload: ProbePayload,
  receivedAt: Date = new Date(),
): number | null {
  const sent = Date.parse(payload.sentAt);
  if (Number.isNaN(sent)) return null;
  return Math.max(0, receivedAt.getTime() - sent);
}

export interface ProbeCheck {
  name: string;
  passed: boolean;
  detail: string;
}

export function summarizeChecks(checks: ProbeCheck[]): {
  passed: boolean;
  passedCount: number;
  totalCount: number;
} {
  const passedCount = checks.filter((check) => check.passed).length;
  return {
    passed: checks.length > 0 && passedCount === checks.length,
    passedCount,
    totalCount: checks.length,
  };
}
