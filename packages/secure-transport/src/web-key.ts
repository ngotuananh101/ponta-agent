/**
 * Web-side identity storage for the PA-068 prototype.
 *
 * The Ed25519 identity private key (libsodium bytes, not a WebCrypto key) is
 * stored only wrapped: AES-256-GCM encrypted under a WebCrypto key generated
 * with `extractable: false`, kept in IndexedDB via structured clone. The raw
 * private key never goes to localStorage/sessionStorage/cookies and is never
 * stored unwrapped. AAD binds the wrapped blob to the record id, public key
 * and fingerprint.
 *
 * Losing the store (browser data cleared) means a brand-new identity that
 * must pair again; nothing here silently trusts a replacement key, and a
 * corrupt record is never overwritten without an explicit confirmed reset.
 *
 * Multi-tab safety (I3): create/pinPeer/reset perform their
 * check-and-write inside a single readwrite transaction
 * (WrappedKeyStore.transact), so two tabs cannot both create an identity
 * or both pin different peers. Crypto work happens before the transaction;
 * the transaction re-reads and re-validates the current records and only
 * then writes, atomically.
 */
import { encodeFields, fromB64, toB64, utf8 } from './encoding.js';
import { SecureTransportError } from './errors.js';
import {
  createIdentity,
  disposeIdentity,
  fingerprintForPublicKey,
  type Identity,
  importIdentity,
  type PairingPayload,
  validatePairingPayload,
} from './identity.js';
import { PinnedPeer, type PinnedPeerRecord } from './pinning.js';
import { initSecureTransport } from './sodium.js';

/** Transaction-scoped view of a WrappedKeyStore. */
export interface WrappedKeyTransaction {
  get(key: string): Promise<unknown>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
}

/** Minimal async key/value store for structured-cloneable records. */
export interface WrappedKeyStore {
  get(key: string): Promise<unknown>;
  put(key: string, value: unknown): Promise<void>;
  delete(key: string): Promise<void>;
  /**
   * Run `run` atomically against `keys`: reads inside see a consistent
   * snapshot, writes commit together or not at all, and concurrent
   * readwrite transactions (including from other tabs, for IndexedDB)
   * are serialized. The callback must only await transaction requests
   * (and synchronous work) — awaiting unrelated async work would let an
   * IndexedDB transaction auto-commit. Throwing aborts/rolls back.
   *
   * Optional for compatibility with existing custom stores: the vault
   * falls back to an in-process mutex for stores without it, which is
   * atomic within one tab/process but not across tabs. The bundled
   * IndexedDB and memory stores implement real transactions.
   */
  transact?<T>(
    keys: readonly string[],
    mode: 'readonly' | 'readwrite',
    run: (tx: WrappedKeyTransaction) => Promise<T>,
  ): Promise<T>;
}

/** Serialize async critical sections per key object (backing map / store). */
const mutexChains = new WeakMap<object, Promise<void>>();

async function withMutex<T>(key: object, run: () => Promise<T>): Promise<T> {
  const previous = mutexChains.get(key) ?? Promise.resolve();
  let release!: () => void;
  const current = new Promise<void>((resolve) => {
    release = resolve;
  });
  mutexChains.set(
    key,
    previous.then(() => current),
  );
  await previous;
  try {
    return await run();
  } finally {
    release();
  }
}

/**
 * In-memory store for Node tests: pass the same backing Map to a new store
 * to simulate a browser reload (or another tab). Transactions serialize
 * on the shared backing map, so concurrent vaults over one map behave
 * like tabs over one IndexedDB. This is a test double, not browser
 * evidence.
 */
export class MemoryWrappedKeyStore implements WrappedKeyStore {
  readonly backing: Map<string, unknown>;

  constructor(backing: Map<string, unknown> = new Map()) {
    this.backing = backing;
  }

  async get(key: string): Promise<unknown> {
    return this.backing.get(key) ?? null;
  }

  async put(key: string, value: unknown): Promise<void> {
    this.backing.set(key, value);
  }

  async delete(key: string): Promise<void> {
    this.backing.delete(key);
  }

  async transact<T>(
    _keys: readonly string[],
    _mode: 'readonly' | 'readwrite',
    run: (tx: WrappedKeyTransaction) => Promise<T>,
  ): Promise<T> {
    return withMutex(this.backing, async () => {
      // Stage writes so a throwing callback rolls back, like IndexedDB.
      const staged = new Map<string, { value: unknown; deleted?: boolean }>();
      const tx: WrappedKeyTransaction = {
        get: async (key) =>
          staged.has(key)
            ? ((staged.get(key) as { value: unknown }).value ?? null)
            : (this.backing.get(key) ?? null),
        put: async (key, value) => {
          staged.set(key, { value });
        },
        delete: async (key) => {
          staged.set(key, { value: null, deleted: true });
        },
      };
      const result = await run(tx);
      for (const [key, entry] of staged) {
        if (entry.deleted) this.backing.delete(key);
        else this.backing.set(key, entry.value);
      }
      return result;
    });
  }
}

export interface IndexedDbStoreOptions {
  databaseName?: string;
  storeName?: string;
  /** Injectable for tests; defaults to the global indexedDB. */
  indexedDB?: IDBFactory;
}

/** Real IndexedDB-backed store for the browser. */
export class IndexedDbWrappedKeyStore implements WrappedKeyStore {
  private readonly databaseName: string;
  private readonly storeName: string;
  private readonly factory: IDBFactory | undefined;
  private dbPromise: Promise<IDBDatabase> | null = null;

  constructor(options: IndexedDbStoreOptions = {}) {
    this.databaseName = options.databaseName ?? 'ponta-secure-transport';
    this.storeName = options.storeName ?? 'wrapped-keys';
    this.factory =
      options.indexedDB ??
      (typeof indexedDB !== 'undefined' ? indexedDB : undefined);
  }

  async get(key: string): Promise<unknown> {
    return this.transact([key], 'readonly', (tx) => tx.get(key));
  }

  async put(key: string, value: unknown): Promise<void> {
    await this.transact([key], 'readwrite', (tx) => tx.put(key, value));
  }

  async delete(key: string): Promise<void> {
    await this.transact([key], 'readwrite', (tx) => tx.delete(key));
  }

  /**
   * One IndexedDB transaction for the whole callback. Resolves only on
   * tx.oncomplete (writes are durable/visible), rejects on tx.onabort /
   * tx.onerror, and aborts (rolling back) when the callback throws.
   */
  async transact<T>(
    _keys: readonly string[],
    mode: 'readonly' | 'readwrite',
    run: (tx: WrappedKeyTransaction) => Promise<T>,
  ): Promise<T> {
    const db = await this.open();
    return new Promise<T>((resolve, reject) => {
      let settled = false;
      let callbackResult: T;
      let callbackDone = false;
      let callbackError: unknown = null;
      const fail = (error: unknown) => {
        if (settled) return;
        settled = true;
        reject(error);
      };
      let idbTx: IDBTransaction;
      try {
        idbTx = db.transaction(this.storeName, mode);
      } catch (error) {
        // E.g. the connection was closed (versionchange): drop the cached
        // connection so the next call reopens instead of failing forever.
        this.resetConnection(db);
        fail(
          new SecureTransportError(
            'store-unavailable',
            `IndexedDB transaction could not start: ${errorName(error)}`,
          ),
        );
        return;
      }
      const store = idbTx.objectStore(this.storeName);
      const request = <R>(make: () => IDBRequest<R>): Promise<R> =>
        new Promise<R>((resolveRequest, rejectRequest) => {
          let req: IDBRequest<R>;
          try {
            req = make();
          } catch (error) {
            rejectRequest(error);
            return;
          }
          req.onsuccess = () => resolveRequest(req.result);
          req.onerror = () =>
            rejectRequest(
              new SecureTransportError(
                'store-unavailable',
                `IndexedDB request failed: ${req.error?.name ?? 'unknown error'}`,
              ),
            );
        });
      const tx: WrappedKeyTransaction = {
        get: (key) => request(() => store.get(key)),
        put: async (key, value) => {
          await request(() => store.put(value, key));
        },
        delete: async (key) => {
          await request(() => store.delete(key));
        },
      };
      idbTx.oncomplete = () => {
        if (settled) return;
        settled = true;
        if (callbackError !== null) reject(callbackError);
        else if (callbackDone) resolve(callbackResult);
        else
          reject(
            new SecureTransportError(
              'store-unavailable',
              'IndexedDB transaction completed before its callback finished',
            ),
          );
      };
      idbTx.onabort = () => {
        // A callback-thrown error (e.g. pin-mismatch) is the real reason;
        // the abort is just its rollback. Otherwise report the abort.
        if (callbackError !== null) {
          fail(callbackError);
        } else {
          fail(
            new SecureTransportError(
              'store-unavailable',
              `IndexedDB transaction aborted: ${idbTx.error?.name ?? 'unknown error'}`,
            ),
          );
        }
      };
      idbTx.onerror = () => {
        // Request errors abort the transaction; onabort delivers the
        // rejection. Nothing to do here beyond not swallowing silently:
        // if no abort follows, oncomplete/onabort still settles.
      };
      run(tx).then(
        (result) => {
          callbackResult = result;
          callbackDone = true;
          // Resolution waits for tx.oncomplete above.
        },
        (error: unknown) => {
          callbackError = error;
          callbackDone = true;
          try {
            idbTx.abort();
          } catch {
            fail(error);
          }
        },
      );
    });
  }

  private resetConnection(db: IDBDatabase): void {
    try {
      db.close();
    } catch {
      // Already closed.
    }
    this.dbPromise = null;
  }

  private open(): Promise<IDBDatabase> {
    if (!this.factory) {
      return Promise.reject(
        new SecureTransportError(
          'store-unavailable',
          'IndexedDB is not available in this environment',
        ),
      );
    }
    if (!this.dbPromise) {
      const factory = this.factory;
      const storeName = this.storeName;
      const promise = new Promise<IDBDatabase>((resolve, reject) => {
        let settled = false;
        const request = factory.open(this.databaseName, 1);
        request.onupgradeneeded = () => {
          const db = request.result;
          if (!db.objectStoreNames.contains(storeName)) {
            db.createObjectStore(storeName);
          }
        };
        request.onsuccess = () => {
          const db = request.result;
          if (settled) {
            // We already rejected (blocked): don't leak a connection that
            // could block future upgrades.
            db.close();
            return;
          }
          settled = true;
          db.onversionchange = () => this.resetConnection(db);
          resolve(db);
        };
        request.onerror = () => {
          if (settled) return;
          settled = true;
          reject(
            new SecureTransportError(
              'store-unavailable',
              `IndexedDB open failed: ${request.error?.name ?? 'unknown error'}`,
            ),
          );
        };
        request.onblocked = () => {
          if (settled) return;
          settled = true;
          reject(
            new SecureTransportError(
              'store-unavailable',
              'IndexedDB open blocked by another connection; close other tabs and retry',
            ),
          );
        };
      });
      this.dbPromise = promise;
      // Never cache a rejected open: the next call must retry (I3).
      promise.catch(() => {
        if (this.dbPromise === promise) this.dbPromise = null;
      });
    }
    return this.dbPromise;
  }
}

function errorName(error: unknown): string {
  return error instanceof Error ? error.name : 'unknown error';
}

interface IdentityRecord {
  kind: 'ponta-web-identity';
  v: 1;
  wrappingKey: CryptoKey;
  iv: Uint8Array;
  wrappedPrivateKey: Uint8Array;
  identityPublicKey: string;
  fingerprint: string;
}

interface PeerPinRecord {
  kind: 'ponta-web-peer-pin';
  v: 1;
  /** Fingerprint of the web identity this pin was paired under. */
  identityFingerprint: string;
  pin: PinnedPeerRecord;
}

export interface WebIdentityResult {
  identity: Identity;
  fingerprint: string;
  /** True when this call created a brand-new identity. */
  created: boolean;
  /** True when the identity is new and must pair before use. */
  requiresPairing: boolean;
}

export interface WebIdentityVaultOptions {
  recordId?: string;
  subtle?: SubtleCrypto;
}

export class WebIdentityVault {
  private readonly store: WrappedKeyStore;
  private readonly recordId: string;
  private readonly pinRecordId: string;
  private readonly subtle: SubtleCrypto;

  constructor(store: WrappedKeyStore, options: WebIdentityVaultOptions = {}) {
    this.store = store;
    this.recordId = options.recordId ?? 'identity';
    this.pinRecordId = `${this.recordId}:peer-pin`;
    const subtle = options.subtle ?? globalThis.crypto?.subtle;
    if (!subtle) {
      throw new SecureTransportError(
        'store-unavailable',
        'WebCrypto SubtleCrypto is not available in this environment',
      );
    }
    this.subtle = subtle;
  }

  /**
   * Atomic check-and-write over the identity + pin records. Uses the
   * store's transaction when available (IndexedDB: serialized across
   * tabs); otherwise an in-process mutex (single tab/process only).
   */
  private transact<T>(
    mode: 'readonly' | 'readwrite',
    run: (tx: WrappedKeyTransaction) => Promise<T>,
  ): Promise<T> {
    const keys = [this.recordId, this.pinRecordId];
    if (this.store.transact) return this.store.transact(keys, mode, run);
    return withMutex(this.store, () =>
      run({
        get: (key) => this.store.get(key),
        put: (key, value) => this.store.put(key, value),
        delete: (key) => this.store.delete(key),
      }),
    );
  }

  /** Load the stored identity, or null when the store has none. */
  async load(): Promise<WebIdentityResult | null> {
    await initSecureTransport();
    const raw = await this.store.get(this.recordId);
    if (raw === null || raw === undefined) return null;
    const record = validateIdentityRecord(raw);
    const identity = await this.unwrap(record);
    return {
      identity,
      fingerprint: identity.fingerprint,
      created: false,
      requiresPairing: false,
    };
  }

  /**
   * Create and store a new identity. Refuses to overwrite an existing
   * one; the existence check and the write are one atomic transaction,
   * so concurrent tabs cannot both create (the loser gets an error and
   * its throwaway identity is disposed).
   */
  async create(): Promise<WebIdentityResult> {
    await initSecureTransport();
    const existing = await this.store.get(this.recordId);
    if (existing !== null && existing !== undefined) {
      throw identityExistsError();
    }
    const identity = createIdentity();
    try {
      const wrappingKey = await this.subtle.generateKey(
        { name: 'AES-GCM', length: 256 },
        false, // extractable: false — the wrapping key can never leave WebCrypto
        ['encrypt', 'decrypt'],
      );
      const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
      const wrapped = await this.subtle.encrypt(
        {
          name: 'AES-GCM',
          iv: iv as BufferSource,
          additionalData: this.aad(
            identity.publicKey,
            identity.fingerprint,
          ) as BufferSource,
        },
        wrappingKey,
        identity.privateKey as BufferSource,
      );
      const record: IdentityRecord = {
        kind: 'ponta-web-identity',
        v: 1,
        wrappingKey,
        iv,
        wrappedPrivateKey: new Uint8Array(wrapped),
        identityPublicKey: toB64(identity.publicKey),
        fingerprint: identity.fingerprint,
      };
      await this.transact('readwrite', async (tx) => {
        const current = await tx.get(this.recordId);
        if (current !== null && current !== undefined) {
          throw identityExistsError();
        }
        await tx.put(this.recordId, record);
        // A new identity invalidates any pin paired under a previous one,
        // in the same transaction.
        await tx.delete(this.pinRecordId);
      });
    } catch (error) {
      disposeIdentity(identity);
      throw error;
    }
    return {
      identity,
      fingerprint: identity.fingerprint,
      created: true,
      requiresPairing: true,
    };
  }

  /**
   * Load if present, otherwise create. A corrupt existing record throws
   * instead of being silently replaced. If another tab wins the create
   * race, this loads the winner instead of failing. `requiresPairing`
   * tells the caller a fresh identity must go through pairing.
   */
  async loadOrCreate(): Promise<WebIdentityResult> {
    const loaded = await this.load();
    if (loaded) return loaded;
    try {
      return await this.create();
    } catch (error) {
      if (
        error instanceof SecureTransportError &&
        error.code === 'store-corrupt'
      ) {
        const winner = await this.load();
        if (winner) return winner;
      }
      throw error;
    }
  }

  /** Delete identity and peer pin atomically. Requires confirmation. */
  async reset(confirmed: boolean): Promise<void> {
    if (!confirmed) {
      throw new SecureTransportError(
        'confirmation-required',
        'resetting the web identity requires explicit confirmation',
      );
    }
    await this.transact('readwrite', async (tx) => {
      await tx.delete(this.recordId);
      await tx.delete(this.pinRecordId);
    });
  }

  /**
   * Pin the peer identity under the current web identity. The identity
   * check, existing-pin check and write happen in one readwrite
   * transaction: concurrent tabs pinning different peers cannot both
   * succeed. A legacy pin without pairing context can only be upgraded
   * by explicitly re-pairing the same key (fingerprint-confirmed).
   */
  async pinPeer(
    payload: PairingPayload,
    confirmedFingerprint: string,
  ): Promise<PinnedPeer> {
    await initSecureTransport();
    const valid = validatePairingPayload(payload);
    const current = await this.load();
    if (!current) {
      throw new SecureTransportError(
        'pin-required',
        'no web identity exists yet; create and pair before pinning a peer',
      );
    }
    // Fail fast on fingerprint mismatch before opening the transaction.
    new PinnedPeer().pin(valid, confirmedFingerprint);
    return this.transact('readwrite', async (tx) => {
      const identityRaw = await tx.get(this.recordId);
      if (identityRaw === null || identityRaw === undefined) {
        throw new SecureTransportError(
          'pin-required',
          'web identity was removed concurrently; create and pair again',
        );
      }
      const identityRecord = validateIdentityRecord(identityRaw);
      if (identityRecord.fingerprint !== current.fingerprint) {
        throw new SecureTransportError(
          'pin-mismatch',
          'web identity changed concurrently; re-pair explicitly under the new identity',
        );
      }
      const pinRaw = await tx.get(this.pinRecordId);
      let pin: PinnedPeer;
      if (pinRaw === null || pinRaw === undefined) {
        pin = new PinnedPeer();
      } else {
        const existing = validatePeerPinRecordShape(pinRaw);
        if (existing.identityFingerprint !== current.fingerprint) {
          throw new SecureTransportError(
            'pin-mismatch',
            'stored peer pin was paired under a different web identity; re-pair explicitly',
          );
        }
        pin = pinFromStoredRecord(existing.pin, valid);
      }
      pin.pin(valid, confirmedFingerprint);
      const record: PeerPinRecord = {
        kind: 'ponta-web-peer-pin',
        v: 1,
        identityFingerprint: current.fingerprint,
        pin: pin.record as PinnedPeerRecord,
      };
      await tx.put(this.pinRecordId, record);
      return pin;
    });
  }

  /**
   * Load the pinned peer, or null when unpaired. A pin recorded under a
   * different web identity, or a legacy pin without pairing context, is
   * rejected — not silently trusted — until explicit re-pairing.
   */
  async loadPeerPin(): Promise<PinnedPeer | null> {
    await initSecureTransport();
    const snapshot = await this.transact('readonly', async (tx) => ({
      identityRaw: await tx.get(this.recordId),
      pinRaw: await tx.get(this.pinRecordId),
    }));
    if (snapshot.pinRaw === null || snapshot.pinRaw === undefined) return null;
    const record = validatePeerPinRecordShape(snapshot.pinRaw);
    if (snapshot.identityRaw === null || snapshot.identityRaw === undefined) {
      return null;
    }
    const identity = await this.unwrap(
      validateIdentityRecord(snapshot.identityRaw),
    );
    if (record.identityFingerprint !== identity.fingerprint) {
      throw new SecureTransportError(
        'pin-mismatch',
        'stored peer pin was paired under a different web identity; re-pair explicitly',
      );
    }
    return new PinnedPeer(record.pin);
  }

  private aad(publicKey: Uint8Array, fingerprint: string): Uint8Array {
    return encodeFields([
      utf8('ponta-secure-transport/web-identity-wrap/v1'),
      utf8(this.recordId),
      publicKey,
      utf8(fingerprint),
    ]);
  }

  private async unwrap(record: IdentityRecord): Promise<Identity> {
    const publicKey = fromB64(
      record.identityPublicKey,
      32,
      'identityPublicKey',
    );
    if (fingerprintForPublicKey(publicKey) !== record.fingerprint) {
      throw new SecureTransportError(
        'store-corrupt',
        'stored identity fingerprint does not match its public key',
      );
    }
    let privateKey: ArrayBuffer;
    try {
      privateKey = await this.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: record.iv as BufferSource,
          additionalData: this.aad(
            publicKey,
            record.fingerprint,
          ) as BufferSource,
        },
        record.wrappingKey,
        record.wrappedPrivateKey as BufferSource,
      );
    } catch {
      throw new SecureTransportError(
        'store-corrupt',
        'stored identity cannot be unwrapped (corrupt or tampered record); ' +
          'it will not be replaced automatically — reset explicitly to re-pair',
      );
    }
    const identity = importIdentity(new Uint8Array(privateKey));
    if (identity.fingerprint !== record.fingerprint) {
      throw new SecureTransportError(
        'store-corrupt',
        'unwrapped identity does not match the stored fingerprint',
      );
    }
    return identity;
  }
}

function identityExistsError(): SecureTransportError {
  return new SecureTransportError(
    'store-corrupt',
    'an identity record already exists; reset explicitly before creating a new identity',
  );
}

/**
 * Build a PinnedPeer from a stored record inside pinPeer. A legacy record
 * without context may only be upgraded by re-pairing the identical
 * role+key; anything else keeps the explicit re-pair rejection.
 */
function pinFromStoredRecord(
  stored: PinnedPeerRecord,
  payload: PairingPayload,
): PinnedPeer {
  const raw = stored as Partial<PinnedPeerRecord>;
  if (typeof raw.context !== 'string' || raw.context.length === 0) {
    if (
      raw.role === payload.role &&
      raw.identityPublicKey === payload.identityPublicKey &&
      raw.fingerprint === payload.fingerprint
    ) {
      return new PinnedPeer();
    }
    throw new SecureTransportError(
      'context-mismatch',
      'stored peer pin has no pairing context; explicit re-pairing of ' +
        'the pinned peer is required (a different key is never pinned ' +
        'over a legacy record)',
    );
  }
  return new PinnedPeer(stored);
}

function validateIdentityRecord(raw: unknown): IdentityRecord {
  if (typeof raw !== 'object' || raw === null) {
    throw new SecureTransportError(
      'store-corrupt',
      'identity record is not an object',
    );
  }
  const record = raw as Partial<IdentityRecord>;
  if (
    record.kind !== 'ponta-web-identity' ||
    record.v !== 1 ||
    !(record.iv instanceof Uint8Array) ||
    record.iv.length !== 12 ||
    !(record.wrappedPrivateKey instanceof Uint8Array) ||
    typeof record.identityPublicKey !== 'string' ||
    typeof record.fingerprint !== 'string' ||
    typeof record.wrappingKey !== 'object' ||
    record.wrappingKey === null
  ) {
    throw new SecureTransportError(
      'store-corrupt',
      'identity record has an invalid shape',
    );
  }
  const key = record.wrappingKey as CryptoKey;
  if (key.extractable !== false || key.algorithm?.name !== 'AES-GCM') {
    throw new SecureTransportError(
      'store-corrupt',
      'stored wrapping key is not a non-extractable AES-GCM key',
    );
  }
  return record as IdentityRecord;
}

/** Shape check only; PinnedPeer construction validates the pin itself. */
function validatePeerPinRecordShape(raw: unknown): PeerPinRecord {
  if (typeof raw !== 'object' || raw === null) {
    throw new SecureTransportError(
      'store-corrupt',
      'peer pin record is not an object',
    );
  }
  const record = raw as Partial<PeerPinRecord>;
  if (
    record.kind !== 'ponta-web-peer-pin' ||
    record.v !== 1 ||
    typeof record.identityFingerprint !== 'string' ||
    typeof record.pin !== 'object' ||
    record.pin === null
  ) {
    throw new SecureTransportError(
      'store-corrupt',
      'peer pin record has an invalid shape',
    );
  }
  return record as PeerPinRecord;
}
