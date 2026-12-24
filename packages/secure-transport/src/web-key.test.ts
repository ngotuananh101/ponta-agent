import { describe, expect, it } from 'vitest';
import { createIdentity, createPairingPayload } from './index.js';
import {
  IndexedDbWrappedKeyStore,
  MemoryWrappedKeyStore,
  WebIdentityVault,
} from './web-key.js';

const CONTEXT = 'channel:private-ponta-test';

/**
 * Node tests use an in-memory backing map to simulate a browser reload.
 * This is NOT evidence that a real browser IndexedDB behaves the same;
 * that still needs a real-browser run (PA-068).
 */
describe('WebIdentityVault over an in-memory store (simulated reload)', () => {
  it('creates once, then reloads the same identity from wrapped storage', async () => {
    const backing = new Map<string, unknown>();
    const first = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    expect(await first.load()).toBeNull();

    const created = await first.loadOrCreate();
    expect(created.created).toBe(true);
    expect(created.requiresPairing).toBe(true);

    // Simulated reload: a brand-new vault/store over the same backing map.
    const reloaded = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    const loaded = await reloaded.loadOrCreate();
    expect(loaded.created).toBe(false);
    expect(loaded.requiresPairing).toBe(false);
    expect(loaded.fingerprint).toBe(created.fingerprint);
    expect(loaded.identity.publicKey).toEqual(created.identity.publicKey);
  });

  it('stores only a wrapped private key under a non-extractable AES-256-GCM key', async () => {
    const backing = new Map<string, unknown>();
    const vault = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    const created = await vault.create();

    const records = [...backing.values()] as Array<Record<string, unknown>>;
    expect(records).toHaveLength(1);
    const record = records[0] as Record<string, unknown>;
    const wrappingKey = record.wrappingKey as CryptoKey;
    expect(wrappingKey.extractable).toBe(false);
    expect(wrappingKey.algorithm).toMatchObject({
      name: 'AES-GCM',
      length: 256,
    });
    await expect(
      globalThis.crypto.subtle.exportKey('raw', wrappingKey),
    ).rejects.toThrow();

    const wrapped = record.wrappedPrivateKey as Uint8Array;
    expect(wrapped).toBeInstanceOf(Uint8Array);
    expect(
      Buffer.from(wrapped).equals(Buffer.from(created.identity.privateKey)),
    ).toBe(false);
    // No field of the stored record contains the raw private key bytes.
    for (const value of Object.values(record)) {
      if (value instanceof Uint8Array) {
        expect(
          Buffer.from(value).equals(Buffer.from(created.identity.privateKey)),
        ).toBe(false);
      }
      if (typeof value === 'string') {
        expect(value).not.toContain(
          Buffer.from(created.identity.privateKey).toString('base64'),
        );
      }
    }
  });

  it('losing the store means a new identity that must pair again', async () => {
    const backing = new Map<string, unknown>();
    const vault = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    const created = await vault.create();
    const agent = createIdentity();
    const payload = createPairingPayload(agent, 'agent', CONTEXT);
    await vault.pinPeer(payload, payload.fingerprint);

    // Browser data cleared: a completely empty store.
    const fresh = new WebIdentityVault(new MemoryWrappedKeyStore(new Map()));
    expect(await fresh.load()).toBeNull();
    expect(await fresh.loadPeerPin()).toBeNull();
    const recreated = await fresh.loadOrCreate();
    expect(recreated.created).toBe(true);
    expect(recreated.requiresPairing).toBe(true);
    expect(recreated.fingerprint).not.toBe(created.fingerprint);
    // The old pin is not carried over or silently trusted.
    expect(await fresh.loadPeerPin()).toBeNull();
  });

  it('persists the peer pin across reload and rejects replacement pins', async () => {
    const backing = new Map<string, unknown>();
    const vault = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    await vault.create();
    const agent = createIdentity();
    const payload = createPairingPayload(agent, 'agent', CONTEXT);
    await expect(vault.pinPeer(payload, '0000-0000')).rejects.toThrow(
      /fingerprint/i,
    );
    await vault.pinPeer(payload, payload.fingerprint);

    const reloaded = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    const pin = await reloaded.loadPeerPin();
    expect(pin?.record?.fingerprint).toBe(agent.fingerprint);

    const attacker = createIdentity();
    const attackerPayload = createPairingPayload(attacker, 'agent', CONTEXT);
    await expect(
      reloaded.pinPeer(attackerPayload, attackerPayload.fingerprint),
    ).rejects.toThrow(/pinned|replacement/i);
    expect((await reloaded.loadPeerPin())?.record?.fingerprint).toBe(
      agent.fingerprint,
    );
  });

  it('refuses to overwrite a corrupt record; reset needs explicit confirmation', async () => {
    const backing = new Map<string, unknown>();
    const vault = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    const created = await vault.create();
    const [key, value] = [...backing.entries()][0] as [
      string,
      Record<string, unknown>,
    ];
    const wrapped = new Uint8Array(value.wrappedPrivateKey as Uint8Array);
    wrapped[0] = (wrapped[0] ?? 0) ^ 0xff;
    backing.set(key, { ...value, wrappedPrivateKey: wrapped });

    await expect(vault.load()).rejects.toThrow();
    await expect(vault.loadOrCreate()).rejects.toThrow();
    // Still the corrupt record, not a silently created replacement.
    expect(backing.get(key)).toMatchObject({
      fingerprint: created.fingerprint,
    });

    await expect(vault.reset(false)).rejects.toThrow(/confirm/i);
    await vault.reset(true);
    expect(await vault.load()).toBeNull();
    const recreated = await vault.create();
    expect(recreated.fingerprint).not.toBe(created.fingerprint);
  });

  it('reset clears the peer pin together with the identity', async () => {
    const backing = new Map<string, unknown>();
    const vault = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    await vault.create();
    const agent = createIdentity();
    const payload = createPairingPayload(agent, 'agent', CONTEXT);
    await vault.pinPeer(payload, payload.fingerprint);
    await vault.reset(true);
    expect(await vault.loadPeerPin()).toBeNull();
    expect(backing.size).toBe(0);
  });
});

describe('WebIdentityVault multi-tab races (shared backing)', () => {
  it('concurrent create: exactly one identity wins, loadOrCreate converges', async () => {
    const backing = new Map<string, unknown>();
    const a = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    const b = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    const results = await Promise.allSettled([a.create(), b.create()]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((r) => r.status === 'rejected')).toHaveLength(1);
    expect(backing.size).toBe(1);

    const backing2 = new Map<string, unknown>();
    const c = new WebIdentityVault(new MemoryWrappedKeyStore(backing2));
    const d = new WebIdentityVault(new MemoryWrappedKeyStore(backing2));
    const [rc, rd] = await Promise.all([c.loadOrCreate(), d.loadOrCreate()]);
    expect(rc.fingerprint).toBe(rd.fingerprint);
    expect(backing2.size).toBe(1);
  });

  it('concurrent pinPeer with different peers: exactly one pin wins', async () => {
    const backing = new Map<string, unknown>();
    const a = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    const b = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    await a.create();
    const agentA = createIdentity();
    const agentB = createIdentity();
    const payloadA = createPairingPayload(agentA, 'agent', CONTEXT);
    const payloadB = createPairingPayload(agentB, 'agent', CONTEXT);
    const results = await Promise.allSettled([
      a.pinPeer(payloadA, payloadA.fingerprint),
      b.pinPeer(payloadB, payloadB.fingerprint),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((r) => r.status === 'rejected')).toHaveLength(1);
    const stored = await a.loadPeerPin();
    expect([agentA.fingerprint, agentB.fingerprint]).toContain(
      stored?.record?.fingerprint,
    );
    expect(stored?.record?.context).toBe(CONTEXT);
  });

  it('legacy pin without context needs explicit re-pair of the same key', async () => {
    const backing = new Map<string, unknown>();
    const vault = new WebIdentityVault(new MemoryWrappedKeyStore(backing));
    await vault.create();
    const agent = createIdentity();
    const payload = createPairingPayload(agent, 'agent', CONTEXT);
    await vault.pinPeer(payload, payload.fingerprint);
    // Simulate a pre-context record.
    const pinKey = [...backing.keys()].find((k) =>
      k.includes('peer-pin'),
    ) as string;
    const record = backing.get(pinKey) as { pin: Record<string, unknown> };
    const { context: _dropped, ...legacyPin } = record.pin;
    backing.set(pinKey, { ...record, pin: legacyPin });

    await expect(vault.loadPeerPin()).rejects.toThrow(/context.*re-pair/i);
    // A different key cannot use the legacy record to bypass replacement rules.
    const attacker = createIdentity();
    const attackerPayload = createPairingPayload(attacker, 'agent', CONTEXT);
    await expect(
      vault.pinPeer(attackerPayload, attackerPayload.fingerprint),
    ).rejects.toThrow(/re-pair|replacement|pinned/i);
    // Explicit fingerprint-confirmed re-pair of the same key upgrades it.
    const upgraded = await vault.pinPeer(payload, payload.fingerprint);
    expect(upgraded.record?.context).toBe(CONTEXT);
    expect((await vault.loadPeerPin())?.record?.fingerprint).toBe(
      agent.fingerprint,
    );
  });
});

describe('IndexedDbWrappedKeyStore', () => {
  it('fails clearly when IndexedDB is unavailable (Node)', async () => {
    const store = new IndexedDbWrappedKeyStore();
    await expect(store.get('identity')).rejects.toThrow(/IndexedDB/i);
  });

  it('round-trips records through a fake IndexedDB (not browser evidence)', async () => {
    const fake = new FakeIndexedDbFactory();
    const store = new IndexedDbWrappedKeyStore({
      indexedDB: fake as unknown as IDBFactory,
    });
    const vault = new WebIdentityVault(store);
    const created = await vault.create();

    const reloaded = new WebIdentityVault(
      new IndexedDbWrappedKeyStore({
        indexedDB: fake as unknown as IDBFactory,
      }),
    );
    const loaded = await reloaded.load();
    expect(loaded?.fingerprint).toBe(created.fingerprint);

    await reloaded.reset(true);
    expect(await reloaded.load()).toBeNull();
  });
  it('resolves put only on transaction complete and rolls back on abort', async () => {
    const fake = new FakeIndexedDbFactory();
    fake.transactionCompleteDelayMs = 30;
    const store = new IndexedDbWrappedKeyStore({
      indexedDB: fake as unknown as IDBFactory,
    });
    let resolved = false;
    const put = store.put('k', 'v').then(() => {
      resolved = true;
    });
    await new Promise((r) => setTimeout(r, 10));
    expect(resolved).toBe(false);
    await put;
    expect(resolved).toBe(true);
    expect(await store.get('k')).toBe('v');

    fake.transactionCompleteDelayMs = 0;
    fake.failNextRequest = true;
    await expect(store.put('k2', 'v2')).rejects.toThrow(/IndexedDB/i);
    expect(await store.get('k2')).toBeUndefined();
    // Store still usable after an aborted transaction.
    await store.put('k2', 'v2');
    expect(await store.get('k2')).toBe('v2');
  });

  it('recovers after blocked and failed opens (dbPromise reset)', async () => {
    const fake = new FakeIndexedDbFactory();
    const store = new IndexedDbWrappedKeyStore({
      indexedDB: fake as unknown as IDBFactory,
    });
    fake.blockNextOpen = true;
    await expect(store.get('identity')).rejects.toThrow(/blocked/i);
    await store.put('identity', 'x');
    expect(await store.get('identity')).toBe('x');

    const fake2 = new FakeIndexedDbFactory();
    const store2 = new IndexedDbWrappedKeyStore({
      indexedDB: fake2 as unknown as IDBFactory,
    });
    fake2.failNextOpen = true;
    await expect(store2.get('identity')).rejects.toThrow(/IndexedDB/i);
    await store2.put('identity', 'y');
    expect(await store2.get('identity')).toBe('y');
  });

  it('concurrent create/pin across two IndexedDB connections is atomic', async () => {
    const fake = new FakeIndexedDbFactory();
    const makeVault = () =>
      new WebIdentityVault(
        new IndexedDbWrappedKeyStore({
          indexedDB: fake as unknown as IDBFactory,
        }),
      );
    const a = makeVault();
    const b = makeVault();
    const [ra, rb] = await Promise.all([a.loadOrCreate(), b.loadOrCreate()]);
    expect(ra.fingerprint).toBe(rb.fingerprint);

    const agentA = createIdentity();
    const agentB = createIdentity();
    const payloadA = createPairingPayload(agentA, 'agent', CONTEXT);
    const payloadB = createPairingPayload(agentB, 'agent', CONTEXT);
    const results = await Promise.allSettled([
      a.pinPeer(payloadA, payloadA.fingerprint),
      b.pinPeer(payloadB, payloadB.fingerprint),
    ]);
    expect(results.filter((r) => r.status === 'fulfilled')).toHaveLength(1);
    expect(results.filter((r) => r.status === 'rejected')).toHaveLength(1);
    const stored = await a.loadPeerPin();
    expect([agentA.fingerprint, agentB.fingerprint]).toContain(
      stored?.record?.fingerprint,
    );
  });
});

/** Minimal fake covering only the IDB surface the wrapper uses. */
class FakeIndexedDbFactory {
  failNextOpen = false;
  blockNextOpen = false;
  failNextRequest = false;
  transactionCompleteDelayMs = 0;
  private readonly databases = new Map<string, FakeDbState>();

  open(name: string): unknown {
    const request: Record<string, unknown> = {};
    queueMicrotask(() => {
      if (this.blockNextOpen) {
        this.blockNextOpen = false;
        (request.onblocked as (() => void) | undefined)?.();
        return;
      }
      if (this.failNextOpen) {
        this.failNextOpen = false;
        request.error = new Error('injected open failure');
        (request.onerror as (() => void) | undefined)?.();
        return;
      }
      let state = this.databases.get(name);
      const isNew = !state;
      if (!state) {
        state = { stores: new Map(), active: null, waiting: [] };
        this.databases.set(name, state);
      }
      const dbState = state;
      const db: Record<string, unknown> = {
        objectStoreNames: {
          contains: (s: string) => dbState.stores.has(s),
        },
        createObjectStore: (s: string) => {
          dbState.stores.set(s, new Map());
        },
        transaction: (storeName: string, mode: string) =>
          this.transaction(dbState, storeName, mode),
        close: () => undefined,
      };
      request.result = db;
      if (isNew) (request.onupgradeneeded as (() => void) | undefined)?.();
      (request.onsuccess as (() => void) | undefined)?.();
    });
    return request;
  }

  private transaction(
    state: FakeDbState,
    storeName: string,
    _mode: string,
  ): Record<string, unknown> {
    const tx: FakeTx = {
      storeName,
      overlay: new Map(),
      queue: [],
      pending: 0,
      aborted: false,
      completed: false,
      error: null,
      oncomplete: undefined,
      onerror: undefined,
      onabort: undefined,
      objectStore: () => ({
        get: (key: string) => this.request(state, tx, 'get', key),
        put: (value: unknown, key: string) =>
          this.request(state, tx, 'put', key, value),
        delete: (key: string) => this.request(state, tx, 'delete', key),
      }),
      abort: () => this.abort(state, tx),
    };
    if (state.active) state.waiting.push(tx);
    else state.active = tx;
    // A transaction with no requests still completes (async).
    this.scheduleComplete(state, tx);
    return tx as unknown as Record<string, unknown>;
  }

  private request(
    state: FakeDbState,
    tx: FakeTx,
    op: 'get' | 'put' | 'delete',
    key: string,
    value?: unknown,
  ): Record<string, unknown> {
    const request: Record<string, unknown> = {};
    tx.pending += 1;
    tx.queue.push(() => {
      queueMicrotask(() => {
        tx.pending -= 1;
        if (tx.aborted) {
          request.error = new Error('transaction aborted');
          (request.onerror as (() => void) | undefined)?.();
          return;
        }
        if (this.failNextRequest) {
          this.failNextRequest = false;
          const error = new Error('injected request failure');
          request.error = error;
          tx.error = error;
          (request.onerror as (() => void) | undefined)?.();
          (tx.onerror as (() => void) | undefined)?.();
          this.abort(state, tx);
          return;
        }
        const base = state.stores.get(tx.storeName) as Map<string, unknown>;
        if (op === 'get') {
          request.result = tx.overlay.has(key)
            ? (tx.overlay.get(key) as { value: unknown }).value
            : base.get(key);
        } else if (op === 'put') {
          tx.overlay.set(key, { value });
          request.result = key;
        } else {
          tx.overlay.set(key, { value: undefined, deleted: true });
          request.result = undefined;
        }
        (request.onsuccess as (() => void) | undefined)?.();
        this.scheduleComplete(state, tx);
      });
    });
    this.pump(state, tx);
    return request;
  }

  private pump(state: FakeDbState, tx: FakeTx): void {
    if (state.active !== tx) return;
    const jobs = tx.queue.splice(0);
    for (const job of jobs) job();
  }

  private scheduleComplete(state: FakeDbState, tx: FakeTx): void {
    setTimeout(() => {
      if (state.active !== tx || tx.aborted || tx.completed) return;
      if (tx.pending > 0 || tx.queue.length > 0) return;
      tx.completed = true;
      const base = state.stores.get(tx.storeName) as Map<string, unknown>;
      for (const [key, entry] of tx.overlay) {
        if (entry.deleted) base.delete(key);
        else base.set(key, entry.value);
      }
      (tx.oncomplete as (() => void) | undefined)?.();
      this.release(state, tx);
    }, this.transactionCompleteDelayMs);
  }

  private abort(state: FakeDbState, tx: FakeTx): void {
    if (tx.completed || tx.aborted) return;
    tx.aborted = true;
    tx.overlay.clear();
    state.waiting = state.waiting.filter((w) => w !== tx);
    queueMicrotask(() => {
      (tx.onabort as (() => void) | undefined)?.();
      this.release(state, tx);
    });
  }

  private release(state: FakeDbState, tx: FakeTx): void {
    if (state.active !== tx) return;
    state.active = state.waiting.shift() ?? null;
    if (state.active) {
      this.pump(state, state.active);
      this.scheduleComplete(state, state.active);
    }
  }
}

interface FakeDbState {
  stores: Map<string, Map<string, unknown>>;
  active: FakeTx | null;
  waiting: FakeTx[];
}

interface FakeTx {
  storeName: string;
  overlay: Map<string, { value: unknown; deleted?: boolean }>;
  queue: Array<() => void>;
  pending: number;
  aborted: boolean;
  completed: boolean;
  error: Error | null;
  oncomplete: (() => void) | undefined;
  onerror: (() => void) | undefined;
  onabort: (() => void) | undefined;
  objectStore: () => Record<string, unknown>;
  abort: () => void;
}
