/**
 * Lọc fixture PA-005 trước khi lưu: không API key, không dữ liệu cá nhân,
 * không đường dẫn máy thật, không định danh phiên thật.
 *
 * Hàm thuần, có test. Mọi chuỗi đều qua `redactString`; mọi khóa nhạy cảm
 * đều bị thay bằng `[redacted]` bất kể giá trị.
 */

const SENSITIVE_KEY =
  /(^|[_-])(api[_-]?key|auth[_-]?token|access[_-]?token|refresh[_-]?token|secret|password|passwd|authorization|cookie|credential|signature|private[_-]?key)($|[_-])/i;

const MAX_STRING = 8000;

export interface SanitizeOptions {
  /** Giá trị bí mật đã biết (credential, base URL) phải xóa nguyên văn. */
  secrets?: string[];
  /** Đường dẫn gốc repo/máy cần thay bằng `<workspace>`. */
  paths?: string[];
}

export function redactString(
  value: string,
  options: SanitizeOptions = {},
): string {
  let out = value;
  for (const secret of options.secrets ?? []) {
    if (secret) out = out.split(secret).join('[redacted]');
  }
  for (const path of options.paths ?? []) {
    if (path) out = out.split(path).join('<workspace>');
  }
  out = out
    .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/g, 'Bearer [redacted]')
    .replace(/\bsk-ant-[A-Za-z0-9_-]+/g, '[redacted]')
    .replace(/\bsk-[A-Za-z0-9_-]{16,}/g, '[redacted]')
    .replace(/\bgh[pousr]_[A-Za-z0-9]{16,}/g, '[redacted]')
    .replace(/\bAKIA[A-Z0-9]{16}\b/g, '[redacted]')
    .replace(/(https?:\/\/)[^/\s@]+@/g, '$1[redacted]@')
    .replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g, '<email>')
    .replace(/\/run\/user\/\d+/g, '<runtime>')
    .replace(/\/tmp\/[^\s"']+/g, '<tmp>')
    .replace(/\/var\/folders\/[^\s"']+/g, '<tmp>')
    .replace(/\/home\/[^/\s"']+/g, '<home>')
    .replace(/\/Users\/[^/\s"']+/g, '<home>')
    .replace(
      /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi,
      '<uuid>',
    )
    .replace(/\bmsg_[A-Za-z0-9_-]+/g, '<message-id>')
    .replace(/\btoolu_[A-Za-z0-9_-]+/g, '<tool-use-id>')
    .replace(/\breq_[A-Za-z0-9_-]+/g, '<request-id>');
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
  if (key && SENSITIVE_KEY.test(key) && key !== 'apiKeySource') {
    return '[redacted]';
  }
  if (typeof value === 'string') {
    // Nội dung thinking không cần cho fixture và có thể chứa ngữ cảnh riêng.
    if (key === 'thinking') return '[redacted-thinking]';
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
