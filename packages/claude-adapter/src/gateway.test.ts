import { describe, expect, it } from 'vitest';
import {
  buildProviderEnv,
  type ProviderConfig,
  pa005EnvStatus,
  parsePa005GatewayConfig,
} from './gateway.js';

const validEnv = {
  PONTA_PA005_GATEWAY_BASE_URL: 'https://gateway.example.com/anthropic/',
  PONTA_PA005_GATEWAY_AUTH_TOKEN: 'gateway-token-for-test',
  PONTA_PA005_GATEWAY_MODEL: 'gateway-model-1',
};

describe('parsePa005GatewayConfig', () => {
  it('thiếu cấu hình thì BLOCKED, kể cả khi có ANTHROPIC_API_KEY (không fallback)', () => {
    const parsed = parsePa005GatewayConfig({
      ANTHROPIC_API_KEY: 'anthropic-key-must-be-ignored',
      ANTHROPIC_BASE_URL: 'https://api.anthropic.com',
      CLAUDE_CODE_OAUTH_TOKEN: 'oauth-must-be-ignored',
    });
    expect(parsed.ok).toBe(false);
    if (!parsed.ok) {
      expect(parsed.problems.join(' ')).toContain(
        'PONTA_PA005_GATEWAY_BASE_URL',
      );
      expect(parsed.problems.join(' ')).not.toContain(
        'anthropic-key-must-be-ignored',
      );
    }
  });

  it('nhận Custom Gateway với auth token và chuẩn hóa base URL', () => {
    const parsed = parsePa005GatewayConfig(validEnv);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.config.kind).toBe('custom-gateway');
      expect(parsed.config.baseUrl).toBe(
        'https://gateway.example.com/anthropic',
      );
      expect(parsed.config.credential.kind).toBe('auth-token');
    }
  });

  it('nhận api-key thay cho auth-token nhưng không nhận cả hai', () => {
    const { PONTA_PA005_GATEWAY_AUTH_TOKEN: _ignored, ...rest } = validEnv;
    expect(
      parsePa005GatewayConfig({ ...rest, PONTA_PA005_GATEWAY_API_KEY: 'k' }).ok,
    ).toBe(true);
    expect(
      parsePa005GatewayConfig({ ...validEnv, PONTA_PA005_GATEWAY_API_KEY: 'k' })
        .ok,
    ).toBe(false);
  });

  it('từ chối base URL http ngoài localhost, chứa credential và đuôi /v1', () => {
    for (const baseUrl of [
      'http://gateway.example.com',
      'https://user:pass@gateway.example.com',
      'https://gateway.example.com/v1',
      'not-a-url',
    ]) {
      expect(
        parsePa005GatewayConfig({
          ...validEnv,
          PONTA_PA005_GATEWAY_BASE_URL: baseUrl,
        }).ok,
        baseUrl,
      ).toBe(false);
    }
    expect(
      parsePa005GatewayConfig({
        ...validEnv,
        PONTA_PA005_GATEWAY_BASE_URL: 'http://localhost:8080',
      }).ok,
    ).toBe(true);
  });

  it('trạng thái env chỉ set/empty, không lộ giá trị', () => {
    const status = pa005EnvStatus(validEnv);
    expect(JSON.stringify(status)).not.toContain('gateway-token-for-test');
    expect(status.find((s) => s.name.endsWith('MODEL'))?.state).toBe('set');
    expect(status.find((s) => s.name.endsWith('API_KEY'))?.state).toBe('empty');
  });
});

describe('buildProviderEnv', () => {
  const config: ProviderConfig = {
    kind: 'custom-gateway',
    baseUrl: 'https://gateway.example.com',
    credential: { kind: 'auth-token', value: 'gateway-token-for-test' },
    model: 'gateway-model-1',
  };
  const inherited = {
    PATH: '/usr/bin',
    ANTHROPIC_API_KEY: 'anthropic-key-must-not-leak',
    ANTHROPIC_BASE_URL: 'https://api.anthropic.com',
    CLAUDE_CODE_OAUTH_TOKEN: 'oauth-must-not-leak',
    CLAUDE_CODE_USE_BEDROCK: '1',
    PONTA_PA005_GATEWAY_AUTH_TOKEN: 'gateway-token-for-test',
  };

  it('ghim đích gateway, loại credential kế thừa và biến PA-005 khỏi tiến trình con', () => {
    const env = buildProviderEnv(config, inherited);
    expect(env.PATH).toBe('/usr/bin');
    expect(env.ANTHROPIC_BASE_URL).toBe('https://gateway.example.com');
    expect(env.ANTHROPIC_AUTH_TOKEN).toBe('gateway-token-for-test');
    expect(env.ANTHROPIC_API_KEY).toBeUndefined();
    expect(env.CLAUDE_CODE_OAUTH_TOKEN).toBeUndefined();
    expect(env.CLAUDE_CODE_USE_BEDROCK).toBeUndefined();
    expect(env.PONTA_PA005_GATEWAY_AUTH_TOKEN).toBeUndefined();
    expect(env.ANTHROPIC_MODEL).toBe('gateway-model-1');
    expect(env.ANTHROPIC_DEFAULT_HAIKU_MODEL).toBe('gateway-model-1');
    expect(JSON.stringify(env)).not.toContain('anthropic-key-must-not-leak');
    expect(JSON.stringify(env)).not.toContain('oauth-must-not-leak');
  });

  it('kiến trúc giữ anthropic-direct: không đặt base URL (DEFERRED, harness không dùng)', () => {
    const env = buildProviderEnv(
      {
        kind: 'anthropic-direct',
        credential: { kind: 'api-key', value: 'direct-key-for-test' },
        model: 'direct-model',
      },
      inherited,
    );
    expect(env.ANTHROPIC_BASE_URL).toBeUndefined();
    expect(env.ANTHROPIC_API_KEY).toBe('direct-key-for-test');
    expect(env.ANTHROPIC_AUTH_TOKEN).toBeUndefined();
  });
});
