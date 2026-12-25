import { beforeAll, describe, expect, it } from 'vitest';
import {
  createIdentity,
  createPairingPayload,
  decodePairingPayload,
  encodePairingPayload,
  exportIdentityPrivateKey,
  fingerprintForPublicKey,
  HandshakeInitiator,
  HandshakeResponder,
  type Identity,
  importIdentity,
  initSecureTransport,
  MAX_PLAINTEXT_BYTES,
  measureFrameOverhead,
  PinnedPeer,
  PROTOCOL_VERSION,
  type SecureFrame,
  type SecureSession,
  SUITE_ID,
} from './index.js';

const CONTEXT = 'channel:private-ponta-test';

beforeAll(async () => {
  await initSecureTransport();
});

function pinFor(
  peer: Identity,
  role: 'web' | 'agent',
  context = CONTEXT,
): PinnedPeer {
  const payload = createPairingPayload(peer, role, context);
  const pin = new PinnedPeer();
  pin.pin(payload, payload.fingerprint);
  return pin;
}

interface Pair {
  web: Identity;
  agent: Identity;
  webSession: SecureSession;
  agentSession: SecureSession;
}

function establish(web = createIdentity(), agent = createIdentity()): Pair {
  const initiator = new HandshakeInitiator({
    identity: web,
    role: 'web',
    peerPin: pinFor(agent, 'agent'),
    context: CONTEXT,
  });
  const responder = new HandshakeResponder({
    identity: agent,
    role: 'agent',
    peerPin: pinFor(web, 'web'),
    context: CONTEXT,
  });
  const hello = initiator.hello();
  const { response, pending } = responder.acceptHello(hello);
  const { finish, session: webSession } = initiator.acceptResponse(response);
  const agentSession = pending.complete(finish);
  return { web, agent, webSession, agentSession };
}

describe('identity, pairing payload and pinning', () => {
  it('creates an Ed25519 identity with a stable grouped fingerprint', () => {
    const identity = createIdentity();
    expect(identity.publicKey).toHaveLength(32);
    expect(identity.privateKey).toHaveLength(64);
    expect(identity.fingerprint).toBe(
      fingerprintForPublicKey(identity.publicKey),
    );
    expect(identity.fingerprint).toMatch(/^[0-9A-F]{4}(-[0-9A-F]{4}){15}$/);
    const restored = importIdentity(exportIdentityPrivateKey(identity));
    expect(restored.publicKey).toEqual(identity.publicKey);
    expect(restored.fingerprint).toBe(identity.fingerprint);
  });

  it('round-trips a compact QR pairing payload and rejects tampering', () => {
    const agent = createIdentity();
    const payload = createPairingPayload(agent, 'agent', CONTEXT);
    const encoded = encodePairingPayload(payload);
    expect(encoded.startsWith('ponta-pair:v1:')).toBe(true);
    expect(encoded.length).toBeLessThan(400);
    expect(decodePairingPayload(encoded)).toEqual(payload);

    // The fingerprint is not carried in the QR: it is derived from the key
    // and confirmed out of band, so a swapped fingerprint field cannot
    // smuggle a different expectation through the encoded form.
    const other = createIdentity();
    const swapped = { ...payload, fingerprint: other.fingerprint };
    expect(
      decodePairingPayload(encodePairingPayload(swapped)).fingerprint,
    ).toBe(payload.fingerprint);
    expect(() =>
      decodePairingPayload(
        encodePairingPayload({ ...payload, suite: 'downgraded-suite' }),
      ),
    ).toThrow(/suite/i);
    expect(() =>
      decodePairingPayload(encodePairingPayload({ ...payload, v: 0 })),
    ).toThrow(/version/i);
  });

  it('pins only after out-of-band fingerprint confirmation', () => {
    const agent = createIdentity();
    const payload = createPairingPayload(agent, 'agent', CONTEXT);
    const pin = new PinnedPeer();
    expect(() => pin.pin(payload, '0000-0000')).toThrow(/fingerprint/i);
    expect(pin.record).toBeNull();
    pin.pin(payload, payload.fingerprint);
    // Idempotent for the same key.
    pin.pin(payload, payload.fingerprint);
    expect(pin.record?.fingerprint).toBe(agent.fingerprint);
  });

  it('pins from a fingerprint confirmed out of band, not from the payload', () => {
    const agent = createIdentity();
    // Out-of-band channel: the fingerprint as shown on the agent device,
    // read from the identity itself before any pairing payload exists. The
    // user confirms this value; it is never taken from the payload that
    // arrives over the (untrusted) pairing channel.
    const fingerprintShownOnAgentDevice = agent.fingerprint;
    const userConfirmedFingerprint = ` ${fingerprintShownOnAgentDevice.toLowerCase()} `;

    // Pairing channel: only the compact QR string travels, and it does not
    // carry the fingerprint at all (decode derives it from the key).
    const encoded = encodePairingPayload(
      createPairingPayload(agent, 'agent', CONTEXT),
    );
    expect(encoded).not.toContain(fingerprintShownOnAgentDevice);
    const receivedPayload = decodePairingPayload(encoded);

    const pin = new PinnedPeer();
    pin.pin(receivedPayload, userConfirmedFingerprint);
    expect(pin.record?.fingerprint).toBe(fingerprintShownOnAgentDevice);
    expect(pin.record?.identityPublicKey).toBe(
      receivedPayload.identityPublicKey,
    );
  });

  it('rejects a swapped pairing payload against the real out-of-band fingerprint', () => {
    const agent = createIdentity();
    const attacker = createIdentity();
    // What the user reads on the genuine agent device, out of band.
    const fingerprintShownOnAgentDevice = agent.fingerprint;

    // The attacker substitutes its own payload on the pairing channel. It is
    // internally consistent — its fingerprint matches its own key — so
    // confirming with a fingerprint taken from the payload itself would
    // accept it. Only the independent out-of-band value exposes the swap.
    const swappedPayload = decodePairingPayload(
      encodePairingPayload(createPairingPayload(attacker, 'agent', CONTEXT)),
    );
    expect(swappedPayload.fingerprint).toBe(attacker.fingerprint);
    expect(swappedPayload.fingerprint).not.toBe(fingerprintShownOnAgentDevice);

    const pin = new PinnedPeer();
    expect(() =>
      pin.pin(swappedPayload, fingerprintShownOnAgentDevice),
    ).toThrow(/fingerprint/i);
    expect(pin.record).toBeNull();

    // The rejection leaves no poisoned state: the genuine payload still pins
    // against the same out-of-band confirmation.
    const genuinePayload = decodePairingPayload(
      encodePairingPayload(createPairingPayload(agent, 'agent', CONTEXT)),
    );
    pin.pin(genuinePayload, fingerprintShownOnAgentDevice);
    expect(pin.record?.fingerprint).toBe(fingerprintShownOnAgentDevice);
  });

  it('rejects a replacement key and never auto-pins it', () => {
    const agent = createIdentity();
    const attacker = createIdentity();
    const pin = pinFor(agent, 'agent');
    const attackerPayload = createPairingPayload(attacker, 'agent', CONTEXT);
    expect(() => pin.pin(attackerPayload, attackerPayload.fingerprint)).toThrow(
      /pinned|replacement/i,
    );
    expect(pin.record?.fingerprint).toBe(agent.fingerprint);
    expect(() => pin.assertMatches('agent', attacker.publicKey)).toThrow(
      /pinned/i,
    );
  });

  it('resets or re-pairs only with explicit confirmation', () => {
    const agent = createIdentity();
    const replacement = createIdentity();
    const pin = pinFor(agent, 'agent');
    const payload = createPairingPayload(replacement, 'agent', CONTEXT);
    expect(() => pin.reset(false)).toThrow(/confirm/i);
    expect(() =>
      pin.rePair(payload, payload.fingerprint, {
        explicitResetConfirmed: false,
      }),
    ).toThrow(/confirm/i);
    expect(pin.record?.fingerprint).toBe(agent.fingerprint);
    pin.rePair(payload, payload.fingerprint, { explicitResetConfirmed: true });
    expect(pin.record?.fingerprint).toBe(replacement.fingerprint);
    pin.reset(true);
    expect(pin.record).toBeNull();
  });

  it('serializes a pin for caller-owned persistence and restores it', () => {
    const agent = createIdentity();
    const pin = pinFor(agent, 'agent');
    const restored = PinnedPeer.fromJSON(
      JSON.parse(JSON.stringify(pin.toJSON())),
    );
    expect(restored.record?.fingerprint).toBe(agent.fingerprint);
    expect(() => restored.assertMatches('web', agent.publicKey)).toThrow(
      /role/i,
    );
    expect(restored.record?.context).toBe(CONTEXT);
  });

  it('binds the pin to the pairing context', () => {
    const agent = createIdentity();
    const pin = pinFor(agent, 'agent');
    expect(pin.record?.context).toBe(CONTEXT);
    pin.assertMatches('agent', agent.publicKey, CONTEXT);
    expect(() =>
      pin.assertMatches('agent', agent.publicKey, 'channel:other'),
    ).toThrow(/context/i);
    // Same key under a different context is not an idempotent re-pin.
    const otherContext = createPairingPayload(agent, 'agent', 'channel:other');
    expect(() => pin.pin(otherContext, otherContext.fingerprint)).toThrow(
      /context/i,
    );
    expect(pin.record?.context).toBe(CONTEXT);
    // Only explicit re-pairing moves the pin to another context.
    pin.rePair(otherContext, otherContext.fingerprint, {
      explicitResetConfirmed: true,
    });
    expect(pin.record?.context).toBe('channel:other');
  });

  it('rejects a legacy pin record without context until explicit re-pair', () => {
    const agent = createIdentity();
    const legacy = {
      role: 'agent',
      identityPublicKey: b64(agent.publicKey),
      fingerprint: agent.fingerprint,
    };
    expect(() => PinnedPeer.fromJSON(legacy)).toThrow(/context.*re-pair/i);
    expect(() => new PinnedPeer(legacy as never)).toThrow(/context.*re-pair/i);
  });
});

describe('mutually authenticated handshake', () => {
  it('establishes a session and exchanges frames in both directions', () => {
    const { webSession, agentSession } = establish();
    expect(webSession.sessionId).toBe(agentSession.sessionId);
    expect(webSession.transcriptHash).toBe(agentSession.transcriptHash);

    const f1 = webSession.encryptText('xin chào agent');
    expect(f1).toMatchObject({
      type: 'ponta-secure-frame',
      v: PROTOCOL_VERSION,
      suite: SUITE_ID,
      direction: 'web->agent',
      seq: 1,
    });
    expect(f1).not.toHaveProperty('nonce');
    expect(JSON.stringify(f1)).not.toContain('xin chào');
    expect(agentSession.decryptText(f1)).toBe('xin chào agent');

    const f2 = webSession.encrypt(new Uint8Array([0, 1, 2, 255]));
    expect(f2.seq).toBe(2);
    expect(agentSession.decrypt(f2)).toEqual(new Uint8Array([0, 1, 2, 255]));

    const reply = agentSession.encryptText('chào web');
    expect(reply.direction).toBe('agent->web');
    expect(reply.seq).toBe(1);
    expect(webSession.decryptText(reply)).toBe('chào web');
  });

  it('does not expose a usable responder session before key confirmation', () => {
    const web = createIdentity();
    const agent = createIdentity();
    const initiator = new HandshakeInitiator({
      identity: web,
      role: 'web',
      peerPin: pinFor(agent, 'agent'),
      context: CONTEXT,
    });
    const responder = new HandshakeResponder({
      identity: agent,
      role: 'agent',
      peerPin: pinFor(web, 'web'),
      context: CONTEXT,
    });
    const { response, pending } = responder.acceptHello(initiator.hello());
    const { finish, session } = initiator.acceptResponse(response);
    const earlyFrame = session.encryptText('too early');
    // The pending object deliberately has no encrypt/decrypt surface.
    expect(pending).not.toHaveProperty('decrypt');
    expect(pending).not.toHaveProperty('encrypt');
    const badFinish = {
      ...finish,
      keyConfirmation: flipB64(finish.keyConfirmation),
    };
    expect(() => pending.complete(badFinish)).toThrow(/confirmation/i);
    // A failed finish burns the pending handshake; the early frame is never accepted.
    expect(() => pending.complete(finish)).toThrow();
    expect(earlyFrame.seq).toBe(1);
  });

  it('rejects downgrade, wrong context, wrong role and replaced identity', () => {
    const web = createIdentity();
    const agent = createIdentity();
    const makeResponder = (pin: PinnedPeer, context = CONTEXT) =>
      new HandshakeResponder({
        identity: agent,
        role: 'agent',
        peerPin: pin,
        context,
      });
    const makeHello = (
      identity = web,
      role: 'web' | 'agent' = 'web',
      context = CONTEXT,
    ) =>
      new HandshakeInitiator({
        identity,
        role,
        peerPin: pinFor(agent, 'agent'),
        context,
      }).hello();

    expect(() =>
      makeResponder(pinFor(web, 'web')).acceptHello({ ...makeHello(), v: 0 }),
    ).toThrow(/version/i);
    expect(() =>
      makeResponder(pinFor(web, 'web')).acceptHello({
        ...makeHello(),
        suite: 'weaker-suite',
      }),
    ).toThrow(/suite/i);
    expect(() =>
      makeResponder(pinFor(web, 'web'), 'channel:other').acceptHello(
        makeHello(),
      ),
    ).toThrow(/context/i);
    // Same role on both ends is not a web/agent pair.
    expect(() =>
      makeResponder(pinFor(agent, 'agent')).acceptHello(
        makeHello(agent, 'agent'),
      ),
    ).toThrow(/role/i);
    // A validly signing but unpinned replacement identity is refused.
    const attacker = createIdentity();
    expect(() =>
      makeResponder(pinFor(web, 'web')).acceptHello(makeHello(attacker)),
    ).toThrow(/pinned/i);
  });

  it('rejects tampered signature, ephemeral key and key confirmation', () => {
    const web = createIdentity();
    const agent = createIdentity();
    const setup = () => {
      const initiator = new HandshakeInitiator({
        identity: web,
        role: 'web',
        peerPin: pinFor(agent, 'agent'),
        context: CONTEXT,
      });
      const responder = new HandshakeResponder({
        identity: agent,
        role: 'agent',
        peerPin: pinFor(web, 'web'),
        context: CONTEXT,
      });
      const { response, pending } = responder.acceptHello(initiator.hello());
      return { initiator, response, pending };
    };

    const a = setup();
    expect(() =>
      a.initiator.acceptResponse({
        ...a.response,
        signature: flipB64(a.response.signature),
      }),
    ).toThrow(/signature/i);

    const b = setup();
    const otherEphemeral = createIdentity().publicKey;
    expect(() =>
      b.initiator.acceptResponse({
        ...b.response,
        ephemeralPublicKey: b64(otherEphemeral),
      }),
    ).toThrow(/signature/i);

    const c = setup();
    expect(() =>
      c.initiator.acceptResponse({
        ...c.response,
        keyConfirmation: flipB64(c.response.keyConfirmation),
      }),
    ).toThrow(/confirmation/i);

    const d = setup();
    expect(() =>
      d.initiator.acceptResponse({
        ...d.response,
        sessionId: flipB64(d.response.sessionId),
      }),
    ).toThrow(/session/i);
  });

  it('rejects a handshake whose context differs from the pinned context', () => {
    const web = createIdentity();
    const agent = createIdentity();
    expect(
      () =>
        new HandshakeInitiator({
          identity: web,
          role: 'web',
          peerPin: pinFor(agent, 'agent', 'channel:paired'),
          context: CONTEXT,
        }),
    ).toThrow(/context/i);
    expect(
      () =>
        new HandshakeResponder({
          identity: agent,
          role: 'agent',
          peerPin: pinFor(web, 'web', 'channel:paired'),
          context: CONTEXT,
        }),
    ).toThrow(/context/i);
  });

  it('burns the responder on an invalid hello', () => {
    const web = createIdentity();
    const agent = createIdentity();
    const initiator = new HandshakeInitiator({
      identity: web,
      role: 'web',
      peerPin: pinFor(agent, 'agent'),
      context: CONTEXT,
    });
    const responder = new HandshakeResponder({
      identity: agent,
      role: 'agent',
      peerPin: pinFor(web, 'web'),
      context: CONTEXT,
    });
    const hello = initiator.hello();
    expect(() => responder.acceptHello({ ...hello, v: 0 })).toThrow(/version/i);
    expect(() => responder.acceptHello(hello)).toThrow(/already used/i);
  });

  it('expires initiator and pending handshakes and closes them', () => {
    const web = createIdentity();
    const agent = createIdentity();
    let now = 1_000_000;
    const clock = () => now;
    const initiator = new HandshakeInitiator({
      identity: web,
      role: 'web',
      peerPin: pinFor(agent, 'agent'),
      context: CONTEXT,
      timeoutMs: 1_000,
      now: clock,
    });
    expect(initiator.expiresAt).toBe(1_001_000);
    const responder = new HandshakeResponder({
      identity: agent,
      role: 'agent',
      peerPin: pinFor(web, 'web'),
      context: CONTEXT,
      timeoutMs: 1_000,
      now: clock,
    });
    const { response, pending } = responder.acceptHello(initiator.hello());
    expect(pending.expiresAt).toBe(1_001_000);
    expect(pending.expired).toBe(false);
    now += 1_001;
    expect(initiator.expired).toBe(true);
    expect(pending.expired).toBe(true);
    expect(() => initiator.acceptResponse(response)).toThrow(/expired/i);
    initiator.close();
    expect(() => pending.complete({} as never)).toThrow(/expired/i);
    // Expired pending is closed/burned, not reusable.
    expect(() => pending.complete({} as never)).toThrow(/completed or closed/i);
    pending.close();
  });

  it('does not echo long peer-controlled values in encoding errors', () => {
    const secret = `SECRET-${'x'.repeat(500)}`;
    const { webSession, agentSession } = establish();
    const frame = webSession.encryptText('hi');
    const messages: string[] = [];
    const capture = (fn: () => unknown) => {
      try {
        fn();
      } catch (error) {
        messages.push(error instanceof Error ? error.message : String(error));
        return;
      }
      throw new Error('expected throw');
    };
    capture(() => agentSession.decrypt({ ...frame, direction: secret }));
    capture(() => agentSession.decrypt({ ...frame, suite: secret }));
    capture(() => agentSession.decrypt({ ...frame, v: secret } as never));
    capture(() => agentSession.decrypt({ ...frame, [secret]: 1 } as never));
    const web = createIdentity();
    const agent = createIdentity();
    const responder = new HandshakeResponder({
      identity: agent,
      role: 'agent',
      peerPin: pinFor(web, 'web'),
      context: CONTEXT,
    });
    const hello = new HandshakeInitiator({
      identity: web,
      role: 'web',
      peerPin: pinFor(agent, 'agent'),
      context: CONTEXT,
    }).hello();
    capture(() => responder.acceptHello({ ...hello, role: secret } as never));
    capture(() =>
      new HandshakeResponder({
        identity: agent,
        role: 'agent',
        peerPin: pinFor(web, 'web'),
        context: CONTEXT,
      }).acceptHello({ ...hello, type: secret } as never),
    );
    for (const message of messages) {
      expect(message).not.toContain(secret);
      expect(message).not.toContain('x'.repeat(64));
      expect(message.length).toBeLessThan(220);
    }
  });

  it('is single-use: a handshake cannot be completed twice', () => {
    const web = createIdentity();
    const agent = createIdentity();
    const initiator = new HandshakeInitiator({
      identity: web,
      role: 'web',
      peerPin: pinFor(agent, 'agent'),
      context: CONTEXT,
    });
    const responder = new HandshakeResponder({
      identity: agent,
      role: 'agent',
      peerPin: pinFor(web, 'web'),
      context: CONTEXT,
    });
    const hello = initiator.hello();
    expect(() => initiator.hello()).toThrow();
    const { response, pending } = responder.acceptHello(hello);
    const { finish } = initiator.acceptResponse(response);
    expect(() => initiator.acceptResponse(response)).toThrow();
    pending.complete(finish);
    expect(() => pending.complete(finish)).toThrow();
  });
});

describe('frame protection', () => {
  it('rejects tampering without advancing receive state', () => {
    const { webSession, agentSession } = establish();
    const frame = webSession.encryptText('run: ls');
    const tampered: SecureFrame[] = [
      { ...frame, ciphertext: flipB64(frame.ciphertext) },
      { ...frame, seq: frame.seq + 10 },
      { ...frame, direction: 'agent->web' },
      { ...frame, sessionId: flipB64(frame.sessionId) },
      { ...frame, suite: 'weaker-suite' },
      { ...frame, v: 0 },
    ];
    for (const bad of tampered) {
      expect(() => agentSession.decrypt(bad)).toThrow();
    }
    // State did not advance: the genuine frame is still accepted exactly once.
    expect(agentSession.decryptText(frame)).toBe('run: ls');
  });

  it('rejects replay, duplicate and old sequence numbers', () => {
    const { webSession, agentSession } = establish();
    const f1 = webSession.encryptText('one');
    const f2 = webSession.encryptText('two');
    const f3 = webSession.encryptText('three');
    expect(agentSession.decryptText(f2)).toBe('two'); // gap allowed (lost f1)
    expect(() => agentSession.decrypt(f1)).toThrow(/replay|sequence/i);
    expect(() => agentSession.decrypt(f2)).toThrow(/replay|sequence/i);
    expect(agentSession.decryptText(f3)).toBe('three');
    expect(() => agentSession.decrypt(f3)).toThrow(/replay|sequence/i);
  });

  it('rejects frames from the wrong source or reflected back', () => {
    const pair = establish();
    const stranger = establish();
    const foreign = stranger.webSession.encryptText('foreign');
    expect(() => pair.agentSession.decrypt(foreign)).toThrow();
    const own = pair.agentSession.encryptText('mine');
    expect(() => pair.agentSession.decrypt(own)).toThrow(/direction/i);
  });

  it('enforces the prototype plaintext size limit and allows empty frames', () => {
    const { webSession, agentSession } = establish();
    const empty = webSession.encrypt(new Uint8Array(0));
    expect(agentSession.decrypt(empty)).toEqual(new Uint8Array(0));
    expect(() =>
      webSession.encrypt(new Uint8Array(MAX_PLAINTEXT_BYTES + 1)),
    ).toThrow(/too large|size/i);
  });

  it('measures plaintext, ciphertext, base64 and JSON overhead', () => {
    const { webSession } = establish();
    const plaintext = new TextEncoder().encode('x'.repeat(100));
    const frame = webSession.encrypt(plaintext);
    const overhead = measureFrameOverhead(frame, plaintext.length);
    expect(overhead.plaintextBytes).toBe(100);
    expect(overhead.ciphertextBytes).toBe(100 + 16); // Poly1305 tag
    expect(overhead.base64CiphertextBytes).toBe(frame.ciphertext.length);
    expect(overhead.frameJsonBytes).toBe(
      new TextEncoder().encode(JSON.stringify(frame)).length,
    );
    expect(overhead.overheadBytes).toBe(overhead.frameJsonBytes - 100);
    expect(overhead.overheadBytes).toBeGreaterThan(16);
  });

  it('close() disables the session permanently', () => {
    const { webSession, agentSession } = establish();
    const frame = webSession.encryptText('before close');
    agentSession.close();
    agentSession.close();
    expect(agentSession.closed).toBe(true);
    expect(() => agentSession.decrypt(frame)).toThrow(/closed/i);
    expect(() => agentSession.encryptText('nope')).toThrow(/closed/i);
  });
});

describe('forward secrecy (prototype level)', () => {
  it('a reconnect derives fresh keys and old frames are rejected', () => {
    const web = createIdentity();
    const agent = createIdentity();
    const first = establish(web, agent);
    const oldFrame = first.webSession.encryptText('same plaintext');
    expect(first.agentSession.decryptText(oldFrame)).toBe('same plaintext');
    first.webSession.close();
    first.agentSession.close();

    const second = establish(web, agent);
    expect(second.webSession.sessionId).not.toBe(first.webSession.sessionId);
    expect(second.webSession.transcriptHash).not.toBe(
      first.webSession.transcriptHash,
    );
    const newFrame = second.webSession.encryptText('same plaintext');
    expect(newFrame.seq).toBe(oldFrame.seq);
    expect(newFrame.ciphertext).not.toBe(oldFrame.ciphertext);
    expect(() => second.agentSession.decrypt(oldFrame)).toThrow();
    // Even with the sessionId field rewritten, the old ciphertext does not open
    // under the new session keys (AAD + key both differ).
    expect(() =>
      second.agentSession.decrypt({
        ...oldFrame,
        sessionId: second.webSession.sessionId,
      }),
    ).toThrow();
    expect(second.agentSession.decryptText(newFrame)).toBe('same plaintext');
  });

  it('identity private keys alone do not open a captured frame', async () => {
    // Prototype-level check only: with both long-term identity private keys
    // but no ephemeral/session keys, direct AEAD attempts on the captured
    // ciphertext fail. This is not a formal forward-secrecy proof.
    const pair = establish();
    const frame = pair.webSession.encryptText('captured');
    const sodium = (await import('libsodium-wrappers')).default as unknown as {
      ready: Promise<void>;
      from_base64: (v: string, variant: number) => Uint8Array;
      base64_variants: { URLSAFE_NO_PADDING: number };
      crypto_aead_xchacha20poly1305_ietf_decrypt: (
        n: null,
        c: Uint8Array,
        aad: Uint8Array,
        nonce: Uint8Array,
        key: Uint8Array,
      ) => Uint8Array;
    };
    await sodium.ready;
    const ciphertext = sodium.from_base64(
      frame.ciphertext,
      sodium.base64_variants.URLSAFE_NO_PADDING,
    );
    for (const identity of [pair.web, pair.agent]) {
      for (const keyMaterial of [
        identity.privateKey.slice(0, 32),
        identity.privateKey.slice(32),
      ]) {
        expect(() =>
          sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
            null,
            ciphertext,
            new Uint8Array(0),
            new Uint8Array(24),
            keyMaterial,
          ),
        ).toThrow();
      }
    }
  });
});

function b64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function flipB64(value: string): string {
  const bytes = Buffer.from(value, 'base64url');
  bytes[0] = (bytes[0] ?? 0) ^ 0xff;
  return bytes.toString('base64url');
}
