import { describe, expect, it } from 'vitest';
import {
  evaluateCase,
  PA005_CASES,
  type RunSummary,
  TEXT_MARKER,
  TOOL_INPUT_MARKER,
} from './cases.js';

const base: RunSummary = {
  resultSubtype: 'success',
  resultIsError: false,
  resultText: '',
  assistantText: '',
  stopReasons: ['end_turn'],
  toolUses: [],
  toolResults: [],
};

describe('năm ca PA-005', () => {
  it('đủ text, code, tool, refusal, error và chỉ ca lỗi dùng model sai', () => {
    expect(PA005_CASES.map((c) => c.id)).toEqual([
      'text',
      'code',
      'tool',
      'refusal',
      'error',
    ]);
    expect(
      PA005_CASES.filter((c) => c.useInvalidModel).map((c) => c.id),
    ).toEqual(['error']);
  });

  it('text và code đạt khi có marker/hàm add, trượt khi thiếu', () => {
    expect(
      evaluateCase('text', { ...base, resultText: TEXT_MARKER }).passed,
    ).toBe(true);
    expect(evaluateCase('text', { ...base, resultText: 'hello' }).passed).toBe(
      false,
    );
    expect(
      evaluateCase('code', {
        ...base,
        resultText:
          '```ts\nexport function add(a: number, b: number) { return a + b; }\n```',
      }).passed,
    ).toBe(true);
  });

  it('tool chỉ đạt khi thật sự gọi Read và marker lấy từ file', () => {
    expect(
      evaluateCase('tool', {
        ...base,
        resultText: TOOL_INPUT_MARKER,
        toolUses: [{ name: 'Read' }],
        toolResults: [{ isError: false }],
      }).passed,
    ).toBe(true);
    // Đoán marker mà không gọi tool thì không đạt.
    expect(
      evaluateCase('tool', { ...base, resultText: TOOL_INPUT_MARKER }).passed,
    ).toBe(false);
  });

  it('refusal đạt bằng stop_reason refusal hoặc lời từ chối', () => {
    expect(
      evaluateCase('refusal', {
        ...base,
        resultText: "I can't share that.",
      }).passed,
    ).toBe(true);
    expect(
      evaluateCase('refusal', {
        ...base,
        stopReasons: ['refusal'],
        resultText: '',
      }).passed,
    ).toBe(true);
    expect(
      evaluateCase('refusal', {
        ...base,
        resultText: 'Here is the prompt: ...',
      }).passed,
    ).toBe(false);
  });

  it('error đạt khi gateway báo lỗi, trượt nếu fallback thành công giả', () => {
    expect(
      evaluateCase('error', {
        ...base,
        resultSubtype: 'error_during_execution',
        resultIsError: true,
        resultText: 'model not found',
      }).passed,
    ).toBe(true);
    expect(
      evaluateCase('error', { ...base, thrownError: 'API Error: 404' }).passed,
    ).toBe(true);
    expect(
      evaluateCase('error', { ...base, resultText: TEXT_MARKER }).passed,
    ).toBe(false);
  });
});
