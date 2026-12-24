import {
  assertContext,
  assertExactKeys,
  assertRole,
  assertVersionAndSuite,
  encodeFields,
  fromB64,
  fromUtf8,
  MAX_PLAINTEXT_BYTES,
  otherRole,
  PROTOCOL_VERSION,
  type Role,
  SUITE_ID,
  toB64,
  u64be,
  utf8,
} from './encoding.js';
import { SecureTransportError } from './errors.js';
import type { Identity } from './identity.js';
import type { PinnedPeer } from './pinning.js';
import { requireInitialized, type Sodium } from './sodium.js';

export interface HandshakeOptions {
  identity: Identity;
  role: Role;
  /** Pin of the peer identity; the peer must already be paired. */
  peerPin: PinnedPeer;
  /**
   * Channel/context binding, identical on both ends (e.g. relay channel).
   * Must equal the context the peer pin was paired under.
   */
  context: string;
  /**
   * Handshake lifetime in milliseconds from construction (initiator /
   * responder) or from acceptHello (pending). Defaults to
   * DEFAULT_HANDSHAKE_TIMEOUT_MS. On expiry the handshake is closed and
   * its ephemeral/session key material zeroed; it cannot be reused.
   */
  timeoutMs?: number;
  /** Injectable clock (epoch ms) for tests; defaults to Date.now. */
  now?: () => number;
}

export const DEFAULT_HANDSHAKE_TIMEOUT_MS = 120_000;

interface Expiry {
  readonly expiresAt: number;
  readonly timeoutMs: number;
  readonly now: () => number;
}

function makeExpiry(options: HandshakeOptions): Expiry {
  const timeoutMs = options.timeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new SecureTransportError(
      'handshake-state',
      'handshake timeoutMs must be a positive number of milliseconds',
    );
  }
  const now = options.now ?? Date.now;
  return { expiresAt: now() + timeoutMs, timeoutMs, now };
}

function isExpired(expiry: Expiry): boolean {
  return expiry.now() >= expiry.expiresAt;
}

function expiredError(): SecureTransportError {
  return new SecureTransportError(
    'handshake-expired',
    'handshake expired before completion; start a fresh handshake',
  );
}

/** Auto-close timer; unref'd where supported so it never keeps a process alive. */
function armExpiryTimer(
  expiry: Expiry,
  onExpire: () => void,
): ReturnType<typeof setTimeout> {
  const delay = Math.min(
    Math.max(expiry.expiresAt - expiry.now(), 0),
    2_147_483_647,
  );
  const timer = setTimeout(onExpire, delay);
  (timer as { unref?: () => void }).unref?.();
  return timer;
}

export interface HandshakeHello {
  type: 'ponta-secure-hello';
  v: number;
  suite: string;
  context: string;
  role: Role;
  sessionId: string;
  identityPublicKey: string;
  ephemeralPublicKey: string;
  nonce: string;
}

export interface HandshakeResponse {
  type: 'ponta-secure-response';
  v: number;
  suite: string;
  context: string;
  role: Role;
  sessionId: string;
  identityPublicKey: string;
  ephemeralPublicKey: string;
  nonce: string;
  signature: string;
  keyConfirmation: string;
}

export interface HandshakeFinish {
  type: 'ponta-secure-finish';
  v: number;
  suite: string;
  context: string;
  role: Role;
  sessionId: string;
  signature: string;
  keyConfirmation: string;
}

export interface SecureFrame {
  type: 'ponta-secure-frame';
  v: number;
  suite: string;
  sessionId: string;
  direction: string;
  seq: number;
  ciphertext: string;
}

export interface FrameOverhead {
  plaintextBytes: number;
  ciphertextBytes: number;
  base64CiphertextBytes: number;
  frameJsonBytes: number;
  overheadBytes: number;
}

// Guards against constructing sessions/pending handshakes directly,
// bypassing signature and key-confirmation checks.
const INTERNAL = Symbol('ponta-secure-transport/internal');

interface TranscriptParts {
  context: string;
  sessionId: Uint8Array;
  initiatorRole: Role;
  responderRole: Role;
  initiatorIdentity: Uint8Array;
  responderIdentity: Uint8Array;
  initiatorEphemeral: Uint8Array;
  responderEphemeral: Uint8Array;
  initiatorNonce: Uint8Array;
  responderNonce: Uint8Array;
}

interface DerivedKeys {
  sendKey: Uint8Array;
  receiveKey: Uint8Array;
  ownConfirmation: Uint8Array;
  peerConfirmation: Uint8Array;
  transcriptHash: Uint8Array;
}

function transcriptBytes(parts: TranscriptParts): Uint8Array {
  return encodeFields([
    utf8('ponta-secure-transport/handshake-transcript/v1'),
    utf8(String(PROTOCOL_VERSION)),
    utf8(SUITE_ID),
    utf8(parts.context),
    parts.sessionId,
    utf8(parts.initiatorRole),
    utf8(parts.responderRole),
    parts.initiatorIdentity,
    parts.responderIdentity,
    parts.initiatorEphemeral,
    parts.responderEphemeral,
    parts.initiatorNonce,
    parts.responderNonce,
  ]);
}

function signatureMessage(
  transcript: Uint8Array,
  signerRole: Role,
): Uint8Array {
  return encodeFields([
    utf8('ponta-secure-transport/handshake-signature/v1'),
    utf8(signerRole),
    transcript,
  ]);
}

/**
 * X25519 ephemeral agreement + HKDF-SHA256 (salt = transcript hash,
 * domain-separated info per direction/confirmation). The ephemeral private
 * key and the raw shared secret are zeroed before this returns.
 */
function deriveKeys(
  s: Sodium,
  ownRole: Role,
  ephemeralPrivate: Uint8Array,
  peerEphemeralPublic: Uint8Array,
  transcript: Uint8Array,
): DerivedKeys {
  const transcriptHash = s.crypto_generichash(32, transcript, null);
  let shared: Uint8Array | null = null;
  let prk: Uint8Array | null = null;
  try {
    try {
      shared = s.crypto_scalarmult(ephemeralPrivate, peerEphemeralPublic);
    } catch {
      throw new SecureTransportError(
        'handshake-state',
        'ephemeral key agreement failed (weak peer ephemeral key)',
      );
    }
    if (s.is_zero(shared)) {
      throw new SecureTransportError(
        'handshake-state',
        'ephemeral key agreement produced an all-zero secret',
      );
    }
    prk = s.crypto_kdf_hkdf_sha256_extract(transcriptHash, shared);
    const peerRole = otherRole(ownRole);
    return {
      sendKey: s.crypto_kdf_hkdf_sha256_expand(
        32,
        `ponta-secure/v1/data/${ownRole}->${peerRole}`,
        prk,
      ),
      receiveKey: s.crypto_kdf_hkdf_sha256_expand(
        32,
        `ponta-secure/v1/data/${peerRole}->${ownRole}`,
        prk,
      ),
      ownConfirmation: s.crypto_kdf_hkdf_sha256_expand(
        32,
        `ponta-secure/v1/confirm/${ownRole}`,
        prk,
      ),
      peerConfirmation: s.crypto_kdf_hkdf_sha256_expand(
        32,
        `ponta-secure/v1/confirm/${peerRole}`,
        prk,
      ),
      transcriptHash,
    };
  } finally {
    s.memzero(ephemeralPrivate);
    if (shared) s.memzero(shared);
    if (prk) s.memzero(prk);
  }
}

function verifySignature(
  s: Sodium,
  signature: Uint8Array,
  transcript: Uint8Array,
  signerRole: Role,
  signerPublicKey: Uint8Array,
): void {
  let ok = false;
  try {
    ok = s.crypto_sign_verify_detached(
      signature,
      signatureMessage(transcript, signerRole),
      signerPublicKey,
    );
  } catch {
    ok = false;
  }
  if (!ok) {
    throw new SecureTransportError(
      'signature-invalid',
      'handshake signature verification failed',
    );
  }
}

function verifyConfirmation(
  s: Sodium,
  expected: Uint8Array,
  received: Uint8Array,
): void {
  if (received.length !== expected.length || !s.memcmp(expected, received)) {
    throw new SecureTransportError(
      'key-confirmation-invalid',
      'key confirmation failed; peer does not hold the session keys',
    );
  }
}

function validateOptions(options: HandshakeOptions): void {
  assertRole(options.role);
  assertContext(options.context);
  if (!options.peerPin.record) {
    throw new SecureTransportError(
      'pin-required',
      'peer identity is not pinned; pairing is required before handshake',
    );
  }
  if (options.peerPin.record.role !== otherRole(options.role)) {
    throw new SecureTransportError(
      'role-mismatch',
      `pinned peer role ${options.peerPin.record.role} does not pair with own role ${options.role}`,
    );
  }
  if (options.peerPin.record.context !== options.context) {
    throw new SecureTransportError(
      'context-mismatch',
      'pinned peer context does not match the handshake context; ' +
        'explicit re-pairing is required for a different context',
    );
  }
}

/**
 * Initiator side (typically web). Single use: hello() once, then
 * acceptResponse() once; any failure burns the ephemeral key.
 */
export class HandshakeInitiator {
  private readonly options: HandshakeOptions;
  private readonly expiry: Expiry;
  private timer: ReturnType<typeof setTimeout> | null = null;
  private ephemeral: { publicKey: Uint8Array; privateKey: Uint8Array } | null =
    null;
  private sessionId: Uint8Array | null = null;
  private nonce: Uint8Array | null = null;
  private used = false;

  constructor(options: HandshakeOptions) {
    requireInitialized();
    validateOptions(options);
    this.options = options;
    this.expiry = makeExpiry(options);
    this.timer = armExpiryTimer(this.expiry, () => this.close());
  }

  /** Epoch ms after which this handshake is closed and unusable. */
  get expiresAt(): number {
    return this.expiry.expiresAt;
  }

  get expired(): boolean {
    return isExpired(this.expiry);
  }

  /** Zero the ephemeral key and burn the handshake. Idempotent. */
  close(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    if (this.ephemeral) {
      requireInitialized().memzero(this.ephemeral.privateKey);
      this.ephemeral = null;
    }
    this.used = true;
  }

  hello(): HandshakeHello {
    if (this.expired) {
      this.close();
      throw expiredError();
    }
    if (this.used || this.ephemeral) {
      throw new SecureTransportError(
        'handshake-state',
        'handshake already started',
      );
    }
    const s = requireInitialized();
    this.ephemeral = s.crypto_kx_keypair();
    this.sessionId = s.randombytes_buf(16);
    this.nonce = s.randombytes_buf(32);
    return {
      type: 'ponta-secure-hello',
      v: PROTOCOL_VERSION,
      suite: SUITE_ID,
      context: this.options.context,
      role: this.options.role,
      sessionId: toB64(this.sessionId),
      identityPublicKey: toB64(this.options.identity.publicKey),
      ephemeralPublicKey: toB64(this.ephemeral.publicKey),
      nonce: toB64(this.nonce),
    };
  }

  acceptResponse(response: HandshakeResponse): {
    finish: HandshakeFinish;
    session: SecureSession;
  } {
    if (this.expired) {
      this.close();
      throw expiredError();
    }
    if (this.used || !this.ephemeral || !this.sessionId || !this.nonce) {
      throw new SecureTransportError(
        'handshake-state',
        'handshake is not awaiting a response',
      );
    }
    this.used = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    const ephemeral = this.ephemeral;
    this.ephemeral = null;
    let keys: DerivedKeys | null = null;
    try {
      const peer = validatePeerMessage(response, 'response', this.options);
      if (!requireInitialized().memcmp(peer.sessionId, this.sessionId)) {
        throw new SecureTransportError(
          'session-mismatch',
          'response sessionId does not match the hello sessionId',
        );
      }
      const transcript = transcriptBytes({
        context: this.options.context,
        sessionId: this.sessionId,
        initiatorRole: this.options.role,
        responderRole: peer.role,
        initiatorIdentity: this.options.identity.publicKey,
        responderIdentity: peer.identityPublicKey,
        initiatorEphemeral: ephemeral.publicKey,
        responderEphemeral: peer.ephemeralPublicKey,
        initiatorNonce: this.nonce,
        responderNonce: peer.nonce,
      });
      const s = requireInitialized();
      verifySignature(
        s,
        peer.signature,
        transcript,
        peer.role,
        peer.identityPublicKey,
      );
      keys = deriveKeys(
        s,
        this.options.role,
        ephemeral.privateKey,
        peer.ephemeralPublicKey,
        transcript,
      );
      verifyConfirmation(s, keys.peerConfirmation, peer.keyConfirmation);
      const finish: HandshakeFinish = {
        type: 'ponta-secure-finish',
        v: PROTOCOL_VERSION,
        suite: SUITE_ID,
        context: this.options.context,
        role: this.options.role,
        sessionId: toB64(this.sessionId),
        signature: toB64(
          s.crypto_sign_detached(
            signatureMessage(transcript, this.options.role),
            this.options.identity.privateKey,
          ),
        ),
        keyConfirmation: toB64(keys.ownConfirmation),
      };
      const session = new SecureSession(INTERNAL, {
        role: this.options.role,
        sessionId: this.sessionId,
        sendKey: keys.sendKey,
        receiveKey: keys.receiveKey,
        transcriptHash: keys.transcriptHash,
      });
      s.memzero(keys.ownConfirmation);
      s.memzero(keys.peerConfirmation);
      keys = null;
      return { finish, session };
    } catch (error) {
      const s = requireInitialized();
      s.memzero(ephemeral.privateKey);
      if (keys) zeroKeys(s, keys);
      throw error;
    }
  }
}

/**
 * Responder side (typically agent). acceptHello() returns a pending object
 * with no data surface: no frame can be encrypted or decrypted until
 * pending.complete(finish) verifies the initiator's signature and key
 * confirmation.
 */
export class HandshakeResponder {
  private readonly options: HandshakeOptions;
  private readonly expiry: Expiry;
  private used = false;

  constructor(options: HandshakeOptions) {
    requireInitialized();
    validateOptions(options);
    this.options = options;
    this.expiry = makeExpiry(options);
  }

  /** Epoch ms after which this responder refuses (and burns on) a hello. */
  get expiresAt(): number {
    return this.expiry.expiresAt;
  }

  get expired(): boolean {
    return isExpired(this.expiry);
  }

  acceptHello(hello: HandshakeHello): {
    response: HandshakeResponse;
    pending: PendingHandshake;
  } {
    if (this.used) {
      throw new SecureTransportError(
        'handshake-state',
        'responder already used',
      );
    }
    // Burn before validating: an invalid (or expired) hello consumes the
    // responder, so a relay/attacker cannot probe it repeatedly and then
    // present a valid hello to the same object.
    this.used = true;
    if (this.expired) throw expiredError();
    const peer = validatePeerMessage(hello, 'hello', this.options);
    const s = requireInitialized();
    const ephemeral = s.crypto_kx_keypair();
    const nonce = s.randombytes_buf(32);
    let keys: DerivedKeys | null = null;
    try {
      const transcript = transcriptBytes({
        context: this.options.context,
        sessionId: peer.sessionId,
        initiatorRole: peer.role,
        responderRole: this.options.role,
        initiatorIdentity: peer.identityPublicKey,
        responderIdentity: this.options.identity.publicKey,
        initiatorEphemeral: peer.ephemeralPublicKey,
        responderEphemeral: ephemeral.publicKey,
        initiatorNonce: peer.nonce,
        responderNonce: nonce,
      });
      keys = deriveKeys(
        s,
        this.options.role,
        ephemeral.privateKey,
        peer.ephemeralPublicKey,
        transcript,
      );
      const response: HandshakeResponse = {
        type: 'ponta-secure-response',
        v: PROTOCOL_VERSION,
        suite: SUITE_ID,
        context: this.options.context,
        role: this.options.role,
        sessionId: toB64(peer.sessionId),
        identityPublicKey: toB64(this.options.identity.publicKey),
        ephemeralPublicKey: toB64(ephemeral.publicKey),
        nonce: toB64(nonce),
        signature: toB64(
          s.crypto_sign_detached(
            signatureMessage(transcript, this.options.role),
            this.options.identity.privateKey,
          ),
        ),
        keyConfirmation: toB64(keys.ownConfirmation),
      };
      const pending = new PendingHandshake(INTERNAL, {
        options: this.options,
        sessionId: peer.sessionId,
        transcript,
        peerIdentityPublicKey: peer.identityPublicKey,
        keys,
        // Pending gets a full timeout window from acceptHello.
        expiry: makeExpiry(this.options),
      });
      keys = null;
      return { response, pending };
    } catch (error) {
      s.memzero(ephemeral.privateKey);
      if (keys) zeroKeys(s, keys);
      throw error;
    }
  }
}

interface PendingState {
  options: HandshakeOptions;
  sessionId: Uint8Array;
  transcript: Uint8Array;
  peerIdentityPublicKey: Uint8Array;
  keys: DerivedKeys;
  expiry: Expiry;
}

/** Responder-side handshake awaiting the initiator's finish message. */
export class PendingHandshake {
  private state: PendingState | null;
  private readonly expiry: Expiry;
  private timer: ReturnType<typeof setTimeout> | null = null;

  constructor(token: typeof INTERNAL, state: PendingState) {
    if (token !== INTERNAL) {
      throw new SecureTransportError(
        'handshake-state',
        'PendingHandshake is created by HandshakeResponder only',
      );
    }
    this.state = state;
    this.expiry = state.expiry;
    this.timer = armExpiryTimer(this.expiry, () => this.close());
  }

  /** Epoch ms after which this pending handshake is closed and unusable. */
  get expiresAt(): number {
    return this.expiry.expiresAt;
  }

  get expired(): boolean {
    return isExpired(this.expiry);
  }

  complete(finish: HandshakeFinish): SecureSession {
    if (!this.state) {
      throw new SecureTransportError(
        'handshake-state',
        'pending handshake already completed or closed',
      );
    }
    const state = this.state;
    this.state = null;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    const s = requireInitialized();
    if (isExpired(state.expiry)) {
      zeroKeys(s, state.keys);
      throw expiredError();
    }
    try {
      assertExactKeys(
        finish,
        [
          'type',
          'v',
          'suite',
          'context',
          'role',
          'sessionId',
          'signature',
          'keyConfirmation',
        ],
        'handshake finish',
      );
      if (finish.type !== 'ponta-secure-finish') {
        throw new SecureTransportError(
          'invalid-message',
          'expected handshake finish',
        );
      }
      assertVersionAndSuite(finish, 'handshake finish');
      assertRole(finish.role);
      if (finish.role !== otherRole(state.options.role)) {
        throw new SecureTransportError(
          'role-mismatch',
          `finish role ${finish.role} does not pair with ${state.options.role}`,
        );
      }
      if (finish.context !== state.options.context) {
        throw new SecureTransportError(
          'context-mismatch',
          'finish context does not match the expected channel context',
        );
      }
      const sessionId = fromB64(finish.sessionId, 16, 'sessionId');
      if (!s.memcmp(sessionId, state.sessionId)) {
        throw new SecureTransportError(
          'session-mismatch',
          'finish sessionId does not match the handshake sessionId',
        );
      }
      const signature = fromB64(finish.signature, 64, 'signature');
      verifySignature(
        s,
        signature,
        state.transcript,
        finish.role,
        state.peerIdentityPublicKey,
      );
      const confirmation = fromB64(
        finish.keyConfirmation,
        32,
        'keyConfirmation',
      );
      verifyConfirmation(s, state.keys.peerConfirmation, confirmation);
      const session = new SecureSession(INTERNAL, {
        role: state.options.role,
        sessionId: state.sessionId,
        sendKey: state.keys.sendKey,
        receiveKey: state.keys.receiveKey,
        transcriptHash: state.keys.transcriptHash,
      });
      s.memzero(state.keys.ownConfirmation);
      s.memzero(state.keys.peerConfirmation);
      return session;
    } catch (error) {
      zeroKeys(s, state.keys);
      throw error;
    }
  }

  close(): void {
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    if (this.state) {
      zeroKeys(requireInitialized(), this.state.keys);
      this.state = null;
    }
  }
}

function zeroKeys(s: Sodium, keys: DerivedKeys): void {
  s.memzero(keys.sendKey);
  s.memzero(keys.receiveKey);
  s.memzero(keys.ownConfirmation);
  s.memzero(keys.peerConfirmation);
}

interface PeerMessage {
  role: Role;
  sessionId: Uint8Array;
  identityPublicKey: Uint8Array;
  ephemeralPublicKey: Uint8Array;
  nonce: Uint8Array;
  signature: Uint8Array;
  keyConfirmation: Uint8Array;
}

function validatePeerMessage(
  message: HandshakeHello | HandshakeResponse,
  kind: 'hello' | 'response',
  options: HandshakeOptions,
): PeerMessage {
  const baseKeys = [
    'type',
    'v',
    'suite',
    'context',
    'role',
    'sessionId',
    'identityPublicKey',
    'ephemeralPublicKey',
    'nonce',
  ];
  assertExactKeys(
    message,
    kind === 'response'
      ? [...baseKeys, 'signature', 'keyConfirmation']
      : baseKeys,
    `handshake ${kind}`,
  );
  const expectedType =
    kind === 'hello' ? 'ponta-secure-hello' : 'ponta-secure-response';
  if (message.type !== expectedType) {
    throw new SecureTransportError(
      'invalid-message',
      `expected ${expectedType}`,
    );
  }
  assertVersionAndSuite(message, `handshake ${kind}`);
  assertRole(message.role);
  if (message.role !== otherRole(options.role)) {
    throw new SecureTransportError(
      'role-mismatch',
      `peer role ${message.role} does not pair with own role ${options.role}`,
    );
  }
  if (message.context !== options.context) {
    throw new SecureTransportError(
      'context-mismatch',
      'peer context does not match the expected channel context',
    );
  }
  const identityPublicKey = fromB64(
    message.identityPublicKey,
    32,
    'identityPublicKey',
  );
  // Pin check before any key agreement: a replacement identity is refused
  // even if it can sign correctly with its own key.
  options.peerPin.assertMatches(
    message.role,
    identityPublicKey,
    options.context,
  );
  const response = message as HandshakeResponse;
  return {
    role: message.role,
    sessionId: fromB64(message.sessionId, 16, 'sessionId'),
    identityPublicKey,
    ephemeralPublicKey: fromB64(
      message.ephemeralPublicKey,
      32,
      'ephemeralPublicKey',
    ),
    nonce: fromB64(message.nonce, 32, 'nonce'),
    signature:
      kind === 'response'
        ? fromB64(response.signature, 64, 'signature')
        : new Uint8Array(0),
    keyConfirmation:
      kind === 'response'
        ? fromB64(response.keyConfirmation, 32, 'keyConfirmation')
        : new Uint8Array(0),
  };
}

interface SessionState {
  role: Role;
  sessionId: Uint8Array;
  sendKey: Uint8Array;
  receiveKey: Uint8Array;
  transcriptHash: Uint8Array;
}

/**
 * Established session. Frames use XChaCha20-Poly1305 with a deterministic
 * counter nonce (role byte + 64-bit sequence in a 24-byte nonce; keys are
 * already direction-separated and fresh per session, and the sequence never
 * repeats within a session, so a nonce is never reused under one key).
 * Receive sequence must strictly increase; gaps are allowed (lost frames),
 * replay/old/duplicate frames are rejected and never advance state.
 */
export class SecureSession {
  readonly role: Role;
  readonly peerRole: Role;
  readonly sessionId: string;
  readonly transcriptHash: string;
  private readonly sessionIdBytes: Uint8Array;
  private readonly transcriptHashBytes: Uint8Array;
  private sendKey: Uint8Array | null;
  private receiveKey: Uint8Array | null;
  private sendSeq = 0;
  private lastReceivedSeq = 0;

  constructor(token: typeof INTERNAL, state: SessionState) {
    if (token !== INTERNAL) {
      throw new SecureTransportError(
        'handshake-state',
        'SecureSession is created by a completed handshake only',
      );
    }
    this.role = state.role;
    this.peerRole = otherRole(state.role);
    this.sessionIdBytes = state.sessionId;
    this.transcriptHashBytes = state.transcriptHash;
    this.sessionId = toB64(state.sessionId);
    this.transcriptHash = toB64(state.transcriptHash);
    this.sendKey = state.sendKey;
    this.receiveKey = state.receiveKey;
  }

  get closed(): boolean {
    return this.sendKey === null;
  }

  encrypt(plaintext: Uint8Array): SecureFrame {
    const s = requireInitialized();
    if (!this.sendKey) {
      throw new SecureTransportError('session-closed', 'session is closed');
    }
    if (plaintext.length > MAX_PLAINTEXT_BYTES) {
      throw new SecureTransportError(
        'plaintext-too-large',
        `plaintext too large: ${plaintext.length} bytes exceeds the ${MAX_PLAINTEXT_BYTES}-byte prototype limit`,
      );
    }
    if (this.sendSeq >= Number.MAX_SAFE_INTEGER) {
      throw new SecureTransportError(
        'session-closed',
        'sequence space exhausted; close and re-handshake',
      );
    }
    const seq = this.sendSeq + 1;
    const direction = `${this.role}->${this.peerRole}`;
    const ciphertext = s.crypto_aead_xchacha20poly1305_ietf_encrypt(
      plaintext,
      this.aad(direction, seq),
      null,
      frameNonce(this.role, seq),
      this.sendKey,
    );
    this.sendSeq = seq;
    return {
      type: 'ponta-secure-frame',
      v: PROTOCOL_VERSION,
      suite: SUITE_ID,
      sessionId: this.sessionId,
      direction,
      seq,
      ciphertext: toB64(ciphertext),
    };
  }

  encryptText(text: string): SecureFrame {
    return this.encrypt(utf8(text));
  }

  decrypt(frame: SecureFrame): Uint8Array {
    const s = requireInitialized();
    if (!this.receiveKey) {
      throw new SecureTransportError('session-closed', 'session is closed');
    }
    assertExactKeys(
      frame,
      ['type', 'v', 'suite', 'sessionId', 'direction', 'seq', 'ciphertext'],
      'secure frame',
    );
    if (frame.type !== 'ponta-secure-frame') {
      throw new SecureTransportError(
        'invalid-message',
        'expected a secure frame',
      );
    }
    assertVersionAndSuite(frame, 'secure frame');
    const expectedDirection = `${this.peerRole}->${this.role}`;
    if (frame.direction !== expectedDirection) {
      throw new SecureTransportError(
        'direction-mismatch',
        `frame direction is not ${expectedDirection}`,
      );
    }
    const sessionId = fromB64(frame.sessionId, 16, 'sessionId');
    if (!s.memcmp(sessionId, this.sessionIdBytes)) {
      throw new SecureTransportError(
        'session-mismatch',
        'frame sessionId does not match this session',
      );
    }
    if (
      typeof frame.seq !== 'number' ||
      !Number.isSafeInteger(frame.seq) ||
      frame.seq < 1
    ) {
      throw new SecureTransportError(
        'frame-invalid',
        'frame seq must be a positive integer',
      );
    }
    if (frame.seq <= this.lastReceivedSeq) {
      throw new SecureTransportError(
        'replay',
        `frame seq ${frame.seq} is a replay or out of order (last accepted ${this.lastReceivedSeq})`,
      );
    }
    const ciphertext = fromB64(frame.ciphertext, null, 'ciphertext');
    if (
      ciphertext.length < 16 ||
      ciphertext.length > MAX_PLAINTEXT_BYTES + 16
    ) {
      throw new SecureTransportError(
        'frame-invalid',
        'frame ciphertext size is invalid',
      );
    }
    let plaintext: Uint8Array;
    try {
      plaintext = s.crypto_aead_xchacha20poly1305_ietf_decrypt(
        null,
        ciphertext,
        this.aad(expectedDirection, frame.seq),
        frameNonce(this.peerRole, frame.seq),
        this.receiveKey,
      );
    } catch {
      // State deliberately not advanced: a forged/tampered frame must not
      // burn the sequence number of the genuine frame that follows.
      throw new SecureTransportError(
        'frame-invalid',
        'frame authentication failed (tampered, wrong source, or wrong session)',
      );
    }
    this.lastReceivedSeq = frame.seq;
    return plaintext;
  }

  decryptText(frame: SecureFrame): string {
    return fromUtf8(this.decrypt(frame));
  }

  /** Zero session keys. Idempotent; the session cannot be reopened. */
  close(): void {
    const s = requireInitialized();
    if (this.sendKey) s.memzero(this.sendKey);
    if (this.receiveKey) s.memzero(this.receiveKey);
    this.sendKey = null;
    this.receiveKey = null;
  }

  private aad(direction: string, seq: number): Uint8Array {
    return encodeFields([
      utf8('ponta-secure-transport/frame-aad/v1'),
      utf8(String(PROTOCOL_VERSION)),
      utf8(SUITE_ID),
      this.sessionIdBytes,
      utf8(direction),
      u64be(seq),
      this.transcriptHashBytes,
    ]);
  }
}

function frameNonce(senderRole: Role, seq: number): Uint8Array {
  const nonce = new Uint8Array(24);
  nonce[0] = senderRole === 'web' ? 1 : 2;
  nonce.set(u64be(seq), 16);
  return nonce;
}

/** Byte accounting for one frame as it would travel over a JSON relay. */
export function measureFrameOverhead(
  frame: SecureFrame,
  plaintextBytes: number,
): FrameOverhead {
  const ciphertextBytes = fromB64(frame.ciphertext, null, 'ciphertext').length;
  const frameJsonBytes = utf8(JSON.stringify(frame)).length;
  return {
    plaintextBytes,
    ciphertextBytes,
    base64CiphertextBytes: frame.ciphertext.length,
    frameJsonBytes,
    overheadBytes: frameJsonBytes - plaintextBytes,
  };
}
