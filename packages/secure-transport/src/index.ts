/**
 * PA-068 prototype: mutually authenticated, encrypted frames between a web
 * client and an agent over an untrusted relay. Prototype only — see the
 * package README for limits. Call `await initSecureTransport()` once before
 * any other function. Web key storage lives in `@ponta/secure-transport/web-key`.
 */
export {
  MAX_PLAINTEXT_BYTES,
  PROTOCOL_VERSION,
  type Role,
  SUITE_ID,
} from './encoding.js';
export {
  SecureTransportError,
  type SecureTransportErrorCode,
} from './errors.js';
export {
  DEFAULT_HANDSHAKE_TIMEOUT_MS,
  type FrameOverhead,
  type HandshakeFinish,
  type HandshakeHello,
  HandshakeInitiator,
  type HandshakeOptions,
  HandshakeResponder,
  type HandshakeResponse,
  measureFrameOverhead,
  PendingHandshake,
  type SecureFrame,
  SecureSession,
} from './handshake.js';
export {
  createIdentity,
  createPairingPayload,
  decodePairingPayload,
  disposeIdentity,
  encodePairingPayload,
  exportIdentityPrivateKey,
  fingerprintForPublicKey,
  type Identity,
  importIdentity,
  type PairingPayload,
} from './identity.js';
export { PinnedPeer, type PinnedPeerRecord } from './pinning.js';
export { initSecureTransport } from './sodium.js';
