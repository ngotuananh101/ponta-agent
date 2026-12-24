import {
  assertContext,
  assertRole,
  fromB64,
  type Role,
  toB64,
} from './encoding.js';
import { SecureTransportError } from './errors.js';
import {
  fingerprintForPublicKey,
  type PairingPayload,
  validatePairingPayload,
} from './identity.js';
import { requireInitialized } from './sodium.js';

export interface PinnedPeerRecord {
  role: Role;
  /**
   * Pairing context (channel binding) this pin was confirmed under. A pin
   * is only valid for handshakes in exactly this context; records written
   * before context binding existed have no context and are rejected until
   * the peer is explicitly re-paired.
   */
  context: string;
  identityPublicKey: string;
  fingerprint: string;
}

/**
 * Pin for one peer identity (one end of the pair; each side keeps its own).
 *
 * Rules enforced here:
 * - first pinning requires the human-confirmed fingerprint (compared out of
 *   band, e.g. QR scan plus fingerprint shown on the other device);
 * - a different key for the same role is always rejected, never auto-pinned;
 * - replacing or clearing a pin requires an explicit confirmed reset/re-pair.
 *
 * Persistence is the caller's job via toJSON()/fromJSON() (the web vault in
 * web-key.ts persists it next to the wrapped identity).
 */
export class PinnedPeer {
  private pinned: PinnedPeerRecord | null;

  constructor(record: PinnedPeerRecord | null = null) {
    this.pinned = record ? validateRecord(record) : null;
  }

  get record(): PinnedPeerRecord | null {
    return this.pinned ? { ...this.pinned } : null;
  }

  pin(payload: PairingPayload, confirmedFingerprint: string): void {
    const valid = validatePairingPayload(payload);
    assertConfirmed(valid, confirmedFingerprint);
    if (this.pinned) {
      if (
        this.pinned.role === valid.role &&
        this.pinned.identityPublicKey === valid.identityPublicKey &&
        this.pinned.context === valid.context
      ) {
        return; // idempotent re-pin of the same key in the same context
      }
      if (
        this.pinned.role === valid.role &&
        this.pinned.identityPublicKey === valid.identityPublicKey
      ) {
        throw new SecureTransportError(
          'context-mismatch',
          'peer identity is pinned for a different pairing context; ' +
            'moving a pin to another context requires explicit re-pairing',
        );
      }
      throw new SecureTransportError(
        'pin-mismatch',
        `a different ${this.pinned.role} identity is already pinned; ` +
          'replacement keys are never pinned automatically — reset explicitly to re-pair',
      );
    }
    this.pinned = recordFromPayload(valid);
  }

  /** Explicit, confirmed re-pairing: the only way to replace a pinned key. */
  rePair(
    payload: PairingPayload,
    confirmedFingerprint: string,
    options: { explicitResetConfirmed: boolean },
  ): void {
    if (!options.explicitResetConfirmed) {
      throw new SecureTransportError(
        'confirmation-required',
        're-pairing requires explicit confirmation that the old pin is discarded',
      );
    }
    const valid = validatePairingPayload(payload);
    assertConfirmed(valid, confirmedFingerprint);
    this.pinned = recordFromPayload(valid);
  }

  reset(confirmed: boolean): void {
    if (!confirmed) {
      throw new SecureTransportError(
        'confirmation-required',
        'resetting a pinned peer requires explicit confirmation',
      );
    }
    this.pinned = null;
  }

  assertMatches(role: Role, publicKey: Uint8Array, context?: string): void {
    if (!this.pinned) {
      throw new SecureTransportError(
        'pin-required',
        'no peer identity is pinned; pairing is required first',
      );
    }
    if (this.pinned.role !== role) {
      throw new SecureTransportError(
        'role-mismatch',
        `pinned peer role is ${this.pinned.role}, not ${role}`,
      );
    }
    if (context !== undefined && this.pinned.context !== context) {
      throw new SecureTransportError(
        'context-mismatch',
        'pinned peer context does not match the handshake context; ' +
          'explicit re-pairing is required for a different context',
      );
    }
    const pinnedKey = fromB64(
      this.pinned.identityPublicKey,
      32,
      'pinned identity',
    );
    const s = requireInitialized();
    if (publicKey.length !== 32 || !s.memcmp(pinnedKey, publicKey)) {
      throw new SecureTransportError(
        'pin-mismatch',
        'peer identity does not match the pinned identity; refusing replacement key',
      );
    }
  }

  toJSON(): PinnedPeerRecord | null {
    return this.record;
  }

  static fromJSON(value: unknown): PinnedPeer {
    if (value === null) return new PinnedPeer();
    return new PinnedPeer(value as PinnedPeerRecord);
  }
}

function assertConfirmed(
  payload: PairingPayload,
  confirmedFingerprint: string,
): void {
  const normalized = confirmedFingerprint.trim().toUpperCase();
  if (normalized !== payload.fingerprint) {
    throw new SecureTransportError(
      'fingerprint-mismatch',
      'confirmed fingerprint does not match the pairing payload fingerprint',
    );
  }
}

function recordFromPayload(payload: PairingPayload): PinnedPeerRecord {
  return {
    role: payload.role,
    context: payload.context,
    identityPublicKey: payload.identityPublicKey,
    fingerprint: payload.fingerprint,
  };
}

function validateRecord(record: PinnedPeerRecord): PinnedPeerRecord {
  assertRole(record.role);
  if (typeof record.context !== 'string' || record.context.length === 0) {
    // Legacy record from before context binding: never silently trust it
    // for any context. The caller must discard it and re-pair explicitly
    // (fingerprint-confirmed) so the new pin carries its context.
    throw new SecureTransportError(
      'context-mismatch',
      'pinned peer record has no pairing context; explicit re-pairing ' +
        'is required before this peer can be used',
    );
  }
  assertContext(record.context);
  const publicKey = fromB64(record.identityPublicKey, 32, 'pinned identity');
  if (record.fingerprint !== fingerprintForPublicKey(publicKey)) {
    throw new SecureTransportError(
      'fingerprint-mismatch',
      'pinned record fingerprint does not match its identity public key',
    );
  }
  return {
    role: record.role,
    context: record.context,
    identityPublicKey: toB64(publicKey),
    fingerprint: record.fingerprint,
  };
}
