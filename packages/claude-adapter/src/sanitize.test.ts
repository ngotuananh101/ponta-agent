import { describe, expect, it } from 'vitest';
import { redactString, sanitizeValue } from './sanitize.js';

describe('sanitize fixture PA-005', () => {
  it('xóa secret nguyên văn, Bearer, sk- và credential trong URL', () => {
    const out = redactString(
      'token=gateway-secret-123 Authorization: Bearer abc.def sk-ant-xyz789 https://user:pass@gateway.example.com/v1',
      { secrets: ['gateway-secret-123'] },
    );
    expect(out).not.toContain('gateway-secret-123');
    expect(out).not.toContain('abc.def');
    expect(out).not.toContain('sk-ant-xyz789');
    expect(out).not.toContain('user:pass');
  });

  it('xóa email, đường dẫn nhà, uuid và id message/tool', () => {
    const out = redactString(
      'owner@example.com /home/someone/repo 123e4567-e89b-12d3-a456-426614174000 msg_01ABC toolu_01XYZ',
    );
    expect(out).not.toContain('owner@example.com');
    expect(out).not.toContain('/home/someone');
    expect(out).not.toContain('123e4567');
    expect(out).toContain('<uuid>');
    expect(
      redactString(
        '/run/user/1000/cc-socks/1.sock /tmp/ponta-pa005-abc/memory/',
      ),
    ).not.toMatch(/1000|ponta-pa005-abc/);
  });

  it('redact khóa nhạy cảm và thinking nhưng giữ usage và apiKeySource', () => {
    const out = sanitizeValue({
      api_key: 'should-not-survive',
      authorization: 'Bearer should-not-survive',
      apiKeySource: 'ANTHROPIC_AUTH_TOKEN',
      usage: { input_tokens: 12, output_tokens: 3 },
      content: [
        { type: 'thinking', thinking: 'private reasoning', signature: 'sig' },
      ],
    }) as Record<string, unknown>;
    const text = JSON.stringify(out);
    expect(text).not.toContain('should-not-survive');
    expect(text).not.toContain('private reasoning');
    expect(text).toContain('ANTHROPIC_AUTH_TOKEN');
    expect(text).toContain('"input_tokens":12');
  });
});
