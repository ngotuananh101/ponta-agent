export type SecureTransportErrorCode =
  | 'invalid-message'
  | 'invalid-encoding'
  | 'invalid-role'
  | 'invalid-context'
  | 'unsupported-version'
  | 'unsupported-suite'
  | 'fingerprint-mismatch'
  | 'pin-mismatch'
  | 'pin-required'
  | 'confirmation-required'
  | 'context-mismatch'
  | 'role-mismatch'
  | 'session-mismatch'
  | 'signature-invalid'
  | 'key-confirmation-invalid'
  | 'handshake-state'
  | 'handshake-expired'
  | 'frame-invalid'
  | 'direction-mismatch'
  | 'replay'
  | 'plaintext-too-large'
  | 'session-closed'
  | 'store-corrupt'
  | 'store-unavailable';

export class SecureTransportError extends Error {
  readonly code: SecureTransportErrorCode;

  constructor(code: SecureTransportErrorCode, message: string) {
    super(message);
    this.name = 'SecureTransportError';
    this.code = code;
  }
}
