import { describe, expect, it } from 'vitest';
import { SecureTransportError } from './errors.js';
import {
  classifyHarnessError,
  classifyNextOutput,
  redactSensitiveText,
  sanitizeCheckDetail,
} from './pa068-harness.js';

const CHANNEL = 'private-pa068-deadbeefcafe';
const SOCKET = '123456.789012';
const AUTH = 'abcdef0123456789:0123456789abcdef0123456789abcdef';
const SECRET = 'super-secret-value-1234567890';

describe('PA-068 harness fixture sanitization', () => {
  it('classifies errors to fixed labels without echoing sensitive detail', () => {
    const error = new Error(
      `subscribe ${CHANNEL} socket_id=${SOCKET} auth=${AUTH} PUSHER_SECRET=${SECRET}`,
    );
    const label = classifyHarnessError(error);
    expect(label).toBe('unexpected-error');
    for (const sensitive of [CHANNEL, SOCKET, AUTH, SECRET]) {
      expect(label).not.toContain(sensitive);
    }
    expect(
      classifyHarnessError(
        new SecureTransportError('pin-mismatch', `channel ${CHANNEL}`),
      ),
    ).toBe('secure-transport:pin-mismatch');
    expect(classifyHarnessError(new Error('timeout waiting subscribed'))).toBe(
      'timeout:subscribed',
    );
    expect(classifyHarnessError(new Error(`timeout waiting ${CHANNEL}`))).toBe(
      'timeout',
    );
    expect(classifyHarnessError(new Error('Next.js auth HTTP 403'))).toBe(
      'next-auth-http-403',
    );
    expect(classifyHarnessError(`raw string with ${SECRET}`)).toBe(
      'unexpected-error',
    );
  });

  it('redacts channel/socket/auth/secret from success detail', () => {
    const detail = redactSensitiveText(
      `ok ${CHANNEL} socket_id=${SOCKET} channel_name=${CHANNEL} auth=${AUTH} PUSHER_SECRET=${SECRET} token=${SECRET}`,
    );
    for (const sensitive of [CHANNEL, SOCKET, AUTH, SECRET]) {
      expect(detail).not.toContain(sensitive);
    }
    expect(detail).toContain('[redacted]');
    expect(sanitizeCheckDetail('handshake 145ms', true)).toBe(
      'handshake 145ms',
    );
    expect(sanitizeCheckDetail(`failed ${CHANNEL} ${SECRET}`, false)).toBe(
      'unexpected-error',
    );
    expect(sanitizeCheckDetail('secure-transport:replay', false)).toBe(
      'secure-transport:replay',
    );
  });

  it('classifies Next.js output to a fixed label, never embedding it raw', () => {
    const output = `Error: listen EADDRINUSE ${CHANNEL} PUSHER_SECRET=${SECRET}`;
    const label = classifyNextOutput(output);
    expect(label).toBe('next-output:eaddrinuse');
    expect(label).not.toContain(SECRET);
    expect(classifyNextOutput(`boom ${SECRET}`)).toBe('next-output:unknown');
    expect(classifyNextOutput('Cannot find module x')).toBe(
      'next-output:module-not-found',
    );
  });
});
