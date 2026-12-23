/**
 * Lọc bằng chứng PA-007 trước khi in/lưu: không secret, không chữ ký kênh,
 * không app id/key, không host/cluster thật, không socket id.
 *
 * Hàm thuần, có test. Metadata nghiệp vụ của probe (seq, vai trò, độ trễ,
 * số lần ký kênh, trạng thái) được giữ để làm bằng chứng.
 */

const SENSITIVE_KEY =
  /(^|[_-])(app[_-]?secret|secret|api[_-]?key|auth|authorization|signature|password|credential|socket[_-]?id|app[_-]?id|app[_-]?key|host|cluster)($|[_-])/i;

const MAX_STRING = 4000;

export interface SanitizeOptions {
  /** Giá trị đã biết (secret, app id/key, host, cluster) phải xóa nguyên văn. */
  secrets?: string[];
}

export function redactString(
  value: string,
  options: SanitizeOptions = {},
): string {
  let out = value;
  // Xóa giá trị dài trước để host/secret lồng nhau không còn mảnh sót.
  const secrets = [...(options.secrets ?? [])]
    .filter(Boolean)
    .sort((a, b) => b.length - a.length);
  for (const secret of secrets) {
    out = out.split(secret).join('[redacted]');
  }
  out = out
    // Chữ ký kênh Pusher dạng "<appKey>:<hmac-sha256 hex>".
    .replace(/\b[A-Za-z0-9_-]+:[0-9a-f]{64}\b/g, '[redacted-auth]')
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/g, 'Bearer [redacted]')
    .replace(/(https?:\/\/)[^/\s@]+@/g, '$1[redacted]@')
    .replace(/\b\d{3,}\.\d{3,}\b/g, '<socket-id>')
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '<email>')
    .replace(/\/home\/[^/\s"']+/g, '<home>')
    .replace(/\/Users\/[^/\s"']+/g, '<home>');
  if (out.length > MAX_STRING) {
    out = `${out.slice(0, MAX_STRING)}…[truncated ${out.length - MAX_STRING} chars]`;
  }
  return out;
}

export function sanitizeValue(
  value: unknown,
  options: SanitizeOptions = {},
  key?: string,
): unknown {
  if (key && SENSITIVE_KEY.test(key)) {
    return '[redacted]';
  }
  if (typeof value === 'string') {
    return redactString(value, options);
  }
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValue(item, options));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = sanitizeValue(v, options, k);
    }
    return out;
  }
  return value;
}
