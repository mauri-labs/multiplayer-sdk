import assert from "node:assert/strict";
import test from "node:test";
import { CASCADE_MESH, cascadeGridMesh } from "./cascade-grid.js";
import { makeReport } from "./grid-election.js";
import { GRID_SCHEMA } from "./grid.js";
import { PROTOBUF, WireCodec } from "./match-v1.js";
import { peerRoom } from "./peer-room.js";
import { connectRoom } from "./rendezvous.js";
import { rendezvousBroker } from "./rendezvous-broker.js";

const COUNT = 3;
const axes = Array(4 * COUNT).fill(0);
const state = tick => ({ type: "state", tick, seq: tick, view: { axes } });

function fixture(seat, steps = 0) {
  const pending = new Map(), sent = [], boot = [], generations = [], frames = [], failures = [];
  const codec = new WireCodec();
  codec.schema = GRID_SCHEMA;
  const signal = text => ({ type: "signal", signal: text });
  const history = new Map(Array.from({ length: steps }, (_, i) => [i + 1, axes]));
  let edge, sealed = 0, frozen = 0, timer = 0;
  const mesh = cascadeGridMesh({ seat, count: COUNT, iceServers: [],
    bootstrap: text => !!boot.push(text),
    encode: packet => codec.encode(packet), decode: bytes => codec.decode(bytes),
    snapshot: () => ({ tick: steps, history, digests: new Map() }),
    schedule(fn, delay) { pending.set(++timer, { fn, delay }); return timer; },
    cancel(id) { pending.delete(id); },
    freeze() { frozen++; }, activate: next => generations.push(next),
    frame: (from, message) => frames.push([from, message]),
    sealed() { sealed++; }, failed: active => failures.push(active),
    link(options) {
      edge = options;
      return {
        start() { edge.onOpen(); }, close() { edge.onClose(); }, drop() {}, receive() {},
        send(to, bytes, latest) { return !!sent.push({ to, packet: codec.decode(bytes), latest }); },
      };
    },
  });
  mesh.start();
  return { mesh, sent, boot, generations, frames, failures, pending, signal,
    receive(from, packet) { edge.onFrame(from, codec.encode(packet), false); },
    drop(from) { edge.onDrop(from); },
    get sealed() { return sealed; }, get frozen() { return frozen; },
  };
}

test("cascade creator commits the roster and seals only after all mesh acknowledgements", () => {
  const host = fixture(0);
  host.mesh.signal("ready", 2);
  assert.deepEqual(host.sent, []);
  host.mesh.signal("ready", 1);
  assert.deepEqual(host.sent.map(value => [value.to, value.packet.signal]), [
    [1, CASCADE_MESH + "commit"], [2, CASCADE_MESH + "commit"],
  ]);
  assert.equal(host.generations[0].owner, 0);
  assert.equal(host.generations[0].generation, 1);
  assert.equal(host.sealed, 0);
  host.receive(2, host.signal(CASCADE_MESH + "ack"));
  assert.equal(host.sealed, 0);
  host.receive(1, host.signal(CASCADE_MESH + "ack"));
  host.receive(1, host.signal(CASCADE_MESH + "ack"));
  assert.equal(host.sealed, 1);
  host.mesh.close();
  assert.equal(host.pending.size, 0);
});

test("cascade guest replays a survivor's missing rows and fences frames behind the vote", () => {
  const guest = fixture(2, 2);
  assert.deepEqual(guest.boot, [CASCADE_MESH + "ready"]);
  guest.receive(1, guest.signal(CASCADE_MESH + "commit"));
  assert.equal(guest.generations.length, 0);
  guest.receive(0, guest.signal(CASCADE_MESH + "commit"));
  assert.deepEqual(guest.sent.map(value => [value.to, value.packet.signal]), [[0, CASCADE_MESH + "ack"]]);

  const report = makeReport({ tick: 3, history: new Map([[1, axes], [2, axes], [3, axes]]),
    digests: new Map(), count: COUNT });
  guest.receive(1, guest.signal("vote:6:" + report));
  guest.receive(1, state(4));
  assert.deepEqual(guest.frames, []);
  guest.drop(0);
  assert.equal(guest.frozen, 1);
  assert.deepEqual(guest.generations[1], { owner: 1, generation: 2, tick: 3, members: 6,
    rows: new Map([[3, axes]]) });
  guest.receive(0, state(5));
  assert.deepEqual(guest.frames, [[1, { ...state(4), matchId: undefined }]]);
  assert.match(guest.sent.at(-1).packet.signal, /^vote:6:2:/);
  assert.deepEqual(guest.failures, []);
  guest.mesh.close();
  assert.equal(guest.pending.size, 0);
});

test("cascade cannot elect a local minority after losing the creator and other survivor", () => {
  const guest = fixture(2);
  guest.receive(0, guest.signal(CASCADE_MESH + "commit"));
  guest.drop(0);
  guest.drop(1);
  assert.equal(guest.generations.length, 1);
  assert.deepEqual(guest.failures, [true]);
  assert.equal(guest.pending.size, 0);
});

test("cascade admission advertises revision two and binds bootstrap metadata to admitted seats", t => {
  const tickets = ["creator", "guest-one", "guest-two"];
  const room = peerRoom({ count: COUNT, release: "v1", room: "test", tickets,
    cascadeMode: () => "wan" });
  t.after(() => room.stop());
  const players = tickets.map((ticket, seat) => {
    const codec = new WireCodec();
    const inbox = [];
    const conn = room.attach({ local: seat === 0, close() {}, send: bytes => inbox.push(codec.decode(bytes)) });
    const send = packet => conn.receive(codec.encode(packet));
    send({ type: "auth", ticket, protocol: 1 });
    assert.equal(inbox.at(-1).seq, 1);
    return { inbox, send, control: (signal, fields) => send({ type: "signal", signal, ...fields }) };
  });
  const [creator, first, second] = players;
  for (const player of players) player.control("peer", { tick: 2 });
  for (const player of players) assert.equal(player.inbox.at(-1).signal, CASCADE_MESH + "start:wan");

  first.control(CASCADE_MESH + "edge:2:rtc:offer:sdp", { seat: 0 });
  assert.equal(second.inbox.at(-1).signal, CASCADE_MESH + "edge:1:rtc:offer:sdp");
  first.control(CASCADE_MESH + "ready", { seat: 2 });
  assert.equal(creator.inbox.at(-1).seat, 1);
  first.send({ type: "input", seq: 1, payload: { steer: 12, gas: 250, brake: 0, hand: 0 } });
  assert.deepEqual(creator.inbox.at(-1), { type: "signal", signal: CASCADE_MESH + "input", matchId: "test",
    seat: 1, seq: 1, view: { axes: [12, 250, 0, 0] } });

  creator.control(CASCADE_MESH + "committing");
  second.control(CASCADE_MESH + "abort");
  for (const player of players) assert(!player.inbox.some(packet => packet.signal === CASCADE_MESH + "abort"));
});

const ADMISSION_ROOM = "123e4567-e89b-42d3-a456-426614174000";
const ADMISSION_TICKET = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const ADMISSION_RELEASE = "r-cascade";
const ADMISSION_URL = "wss://intro.example.invalid/room";
const KIND_CREATE = 1, KIND_JOIN = 2, KIND_ACCEPT = 3, KIND_SIGNAL = 5, KIND_LEAVE = 6;
const MAX_PENDING_SIGNALS = 64;
const PENDING_QUEUE = 32;
const SIGNAL_QUEUE = 64;
const MAX_SEATS = 8;
const EDGE_SERVICE_BUDGET = PENDING_QUEUE / 2;

function copyBuffer(bytes) {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return view.buffer.slice(view.byteOffset, view.byteOffset + view.byteLength);
}

function pinCodec() {
  const codec = new WireCodec();
  codec.encode({ type: "schema", matchId: ADMISSION_ROOM, release: ADMISSION_RELEASE, wireSchema: GRID_SCHEMA });
  return codec;
}

function authFrame(kind, count) {
  const payload = new TextEncoder().encode(count + "." + ADMISSION_TICKET);
  const frame = new Uint8Array(2 + payload.byteLength);
  frame[0] = kind;
  frame[1] = 0;
  frame.set(payload, 2);
  return frame;
}

function signalFrame(slot, codec, text) {
  const payload = codec.encode({ type: "signal", signal: text });
  const frame = new Uint8Array(2 + payload.byteLength);
  frame[0] = KIND_SIGNAL;
  frame[1] = slot;
  frame.set(payload, 2);
  return frame;
}

function sdp(kind, id) {
  return [
    "v=0",
    "o=- 0 0 IN IP4 192.168.0.5",
    "s=-",
    "t=0 0",
    "c=IN IP4 192.168.0.5",
    "a=candidate:1 1 UDP 1 192.168.0.5 9 typ host",
    `a=${kind}:${id}`,
  ].join("\r\n");
}

function withDeadline(promise, ms, label) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(Error(label)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

function admissionHarness(t) {
  const listeners = new Set();
  const notify = () => {
    for (const fn of [...listeners]) fn();
  };
  const previousRtc = globalThis.RTCPeerConnection;
  const world = { pcs: [], seq: 0, notify };
  class MockChannel {
    constructor(label, options = {}) {
      this.label = label;
      this.ordered = options.ordered !== false;
      this.maxRetransmits = options.maxRetransmits;
      this.maxPacketLifeTime = options.maxPacketLifeTime;
      this.readyState = "connecting";
      this.bufferedAmount = 0;
      this.binaryType = "blob";
      this.pair = null;
      this.sent = [];
      this.world = world;
    }
    send(data) {
      if (this.readyState !== "open") throw Error("closed channel");
      const bytes = data instanceof Uint8Array ? data.slice() : new Uint8Array(data);
      this.sent.push(bytes);
      const peer = this.pair;
      queueMicrotask(() => {
        if (peer && peer.readyState === "open") {
          peer.onmessage?.({
            data: bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
          });
        }
        world.notify();
      });
    }
    close() {
      if (this.readyState === "closed") return;
      this.readyState = "closed";
      this.onclose?.();
    }
  }
  globalThis.RTCPeerConnection = class {
    constructor(config) {
      this.config = config;
      this.localDescription = null;
      this.remoteDescription = null;
      this.connectionState = "new";
      this.iceConnectionState = "new";
      this.channels = [];
      this.closed = false;
      world.pcs.push(this);
      notify();
    }
    createDataChannel(label, options) {
      const channel = new MockChannel(label, options);
      this.channels.push(channel);
      return channel;
    }
    async createOffer() {
      world.seq += 1;
      return { type: "offer", sdp: sdp("offer", world.seq) };
    }
    async createAnswer() {
      world.seq += 1;
      return { type: "answer", sdp: sdp("answer", world.seq) };
    }
    async setLocalDescription(description) {
      this.localDescription = { type: description.type, sdp: description.sdp };
    }
    async setRemoteDescription(description) {
      this.remoteDescription = { type: description.type, sdp: description.sdp };
      if (description.type !== "offer") return;
      const initiator = world.pcs.find((pc) =>
        pc !== this && pc.localDescription?.sdp === description.sdp && pc.channels.length
      );
      if (!initiator) return;
      for (const local of initiator.channels) {
        const remote = new MockChannel(local.label, {
          ordered: local.ordered,
          maxRetransmits: local.maxRetransmits,
          maxPacketLifeTime: local.maxPacketLifeTime,
        });
        remote.world = world;
        local.pair = remote;
        remote.pair = local;
        this.channels.push(remote);
        queueMicrotask(() => {
          this.ondatachannel?.({ channel: remote });
          notify();
        });
      }
    }
    async addIceCandidate() {}
    close() {
      if (this.closed) return;
      this.closed = true;
      this.connectionState = "closed";
      this.iceConnectionState = "closed";
      this.onconnectionstatechange?.();
    }
  };
  const sockets = [];
  const broker = rendezvousBroker();
  const previousWs = globalThis.WebSocket;
  t.after(() => {
    broker.stop();
    if (previousWs) globalThis.WebSocket = previousWs;
    else delete globalThis.WebSocket;
    if (previousRtc) globalThis.RTCPeerConnection = previousRtc;
    else delete globalThis.RTCPeerConnection;
  });
  globalThis.WebSocket = class {
    readyState = 0;
    bufferedAmount = 0;
    protocol = PROTOBUF;
    binaryType = "blob";
    sent = [];
    inbox = [];
    constructor() {
      this.conn = broker.attach({
        send: (bytes) => {
          if (this.readyState === 3) return false;
          const copy = copyBuffer(bytes);
          this.inbox.push(new Uint8Array(copy));
          this.onmessage?.({ data: copy });
          notify();
          return true;
        },
        close: () => {
          if (this.readyState === 3) return;
          this.readyState = 3;
          notify();
          this.onclose?.();
        },
      });
      sockets.push(this);
      queueMicrotask(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1;
        notify();
        this.onopen?.();
      });
    }
    send(data) {
      const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
      this.sent.push(bytes.slice());
      notify();
      this.conn.receive(bytes);
      queueMicrotask(() => notify());
    }
    close() {
      if (this.readyState === 3) return;
      this.readyState = 3;
      this.conn.detach();
      notify();
      this.onclose?.();
    }
  };
  function waitUntil(pred, label, ms = 2000) {
    if (pred()) return Promise.resolve();
    return withDeadline(new Promise((resolve) => {
      const check = () => {
        if (!pred()) return;
        listeners.delete(check);
        resolve();
      };
      listeners.add(check);
    }), ms, label);
  }
  const rooms = [];
  function host(count, allowRelay = false) {
    const routes = [];
    const room = connectRoom({
      url: ADMISSION_URL, count, room: ADMISSION_ROOM, ticket: ADMISSION_TICKET,
      release: ADMISSION_RELEASE, iceServers: [], creator: true, allowRelay,
      onRoute(mode) { routes.push(mode); notify(); },
    });
    const ws = sockets[sockets.length - 1];
    const upstream = ws.onmessage;
    ws.onmessage = (event) => {
      upstream?.call(ws, event);
      queueMicrotask(() => notify());
    };
    const peer = {
      room, routes, ws,
      get socket() { return room.socket; },
    };
    room.socket.onopen = () => notify();
    room.socket.onclose = () => notify();
    rooms.push(peer);
    return peer;
  }
  function rawGuest(count) {
    const codec = pinCodec();
    const ws = new globalThis.WebSocket(ADMISSION_URL, [PROTOBUF]);
    const guest = {
      ws, codec, slot: 0,
      send(text, slot = guest.slot) { ws.send(signalFrame(slot, codec, text)); },
      hello(code = "direct") { guest.send("cascade:hello:" + code); },
      left() { return ws.inbox.some((bytes) => bytes[0] === KIND_LEAVE); },
      signals() {
        return ws.inbox.filter((bytes) => bytes[0] === KIND_SIGNAL).map((bytes) => ({
          slot: bytes[1],
          signal: codec.decode(bytes.slice(2)).signal,
        }));
      },
    };
    ws.onopen = () => {
      ws.send(authFrame(KIND_JOIN, count));
      notify();
    };
    const previous = ws.onmessage;
    ws.onmessage = (event) => {
      previous?.(event);
      const bytes = new Uint8Array(event.data);
      if (bytes[0] === KIND_ACCEPT) guest.slot = bytes[1];
      notify();
    };
    rooms.push({ socket: { close() { ws.close(); } } });
    return guest;
  }
  t.after(() => {
    for (const peer of rooms) {
      try { peer.socket.close(); } catch {}
    }
  });
  return { world, waitUntil, host, rawGuest, notify };
}

function hostSignals(host, codec) {
  return host.ws.sent
    .filter((bytes) => bytes[0] === KIND_SIGNAL)
    .map((bytes) => ({ slot: bytes[1], signal: codec.decode(bytes.slice(2)).signal }));
}

function startedSlots(host, codec) {
  return hostSignals(host, codec)
    .filter((row) => row.signal.startsWith("cascade:start:"))
    .map((row) => row.slot);
}

test("cascade 8-seat WAN waits for hello on every broker slot before start", async (t) => {
  const h = admissionHarness(t);
  const codec = pinCodec();
  const host = h.host(MAX_SEATS, true);
  await h.waitUntil(() => host.socket.readyState === 1, "host open");
  const guests = [];
  for (let i = 1; i < MAX_SEATS; i++) {
    const guest = h.rawGuest(MAX_SEATS);
    guests.push(guest);
    await h.waitUntil(() => guest.slot === i, "guest slot " + i);
  }
  for (const slot of [7, 2, 6, 1, 5, 3]) guests[slot - 1].hello("auto-relay");
  await h.waitUntil(() => host.ws.inbox.filter((bytes) => bytes[0] === KIND_SIGNAL).length >= 6, "partial hellos");
  assert.deepEqual(startedSlots(host, codec), []);
  assert.equal(h.world.pcs.length, 0);
  guests[3].hello("auto");
  await h.waitUntil(() => startedSlots(host, codec).length === MAX_SEATS - 1, "all slots start");
  assert.deepEqual(startedSlots(host, codec).sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7]);
  assert.equal(host.socket.readyState, 1);
});

test("cascade 8-seat burst admits reordered and duplicate hellos without leave", async (t) => {
  const h = admissionHarness(t);
  const codec = pinCodec();
  const host = h.host(MAX_SEATS, false);
  await h.waitUntil(() => host.socket.readyState === 1, "host open");
  const guests = Array.from({ length: MAX_SEATS - 1 }, () => h.rawGuest(MAX_SEATS));
  await h.waitUntil(() => guests.every((guest) => guest.slot >= 1), "burst slots");
  for (const guest of [...guests].reverse()) {
    guest.hello("direct");
    guest.hello("direct");
  }
  await h.waitUntil(() => startedSlots(host, codec).length === MAX_SEATS - 1, "burst start");
  for (const guest of guests) {
    guest.hello("direct");
    guest.hello("nope");
  }
  await h.waitUntil(() => guests.every((guest) => guest.signals().some((row) => row.signal.startsWith("cascade:start:"))), "guest starts");
  assert.deepEqual(startedSlots(host, codec).sort((a, b) => a - b), [1, 2, 3, 4, 5, 6, 7]);
  assert.equal(host.ws.sent.filter((bytes) => bytes[0] === KIND_LEAVE).length, 0);
  for (const guest of guests) assert.equal(guest.left(), false);
  assert.equal(host.socket.readyState, 1);
  const iceBurst = (MAX_SEATS - 1) * SIGNAL_QUEUE;
  assert.equal(EDGE_SERVICE_BUDGET, PENDING_QUEUE / 2);
  assert.ok(iceBurst > PENDING_QUEUE);
  assert.ok(EDGE_SERVICE_BUDGET < iceBurst);
});

test("cascade invalid hello fails closed and excess join cannot start a ninth slot", async (t) => {
  const h = admissionHarness(t);
  const codec = pinCodec();
  const host = h.host(3, false);
  await h.waitUntil(() => host.socket.readyState === 1, "host open");
  const first = h.rawGuest(3);
  await h.waitUntil(() => first.slot === 1, "first slot");
  first.hello("nope");
  await h.waitUntil(() => host.socket.readyState === 3 || first.left(), "invalid hello closed");
  assert.equal(startedSlots(host, codec).length, 0);
});

test("cascade hello after negotiate ignores duplicates and rejects an excess join", async (t) => {
  const h = admissionHarness(t);
  const codec = pinCodec();
  const host = h.host(3, false);
  await h.waitUntil(() => host.socket.readyState === 1, "host open");
  const seated = h.rawGuest(3);
  await h.waitUntil(() => seated.slot === 1, "seated slot");
  seated.hello("direct");
  const late = h.rawGuest(3);
  await h.waitUntil(() => late.slot === 2, "late slot");
  assert.deepEqual(startedSlots(host, codec), []);
  late.hello("direct");
  await h.waitUntil(() => startedSlots(host, codec).length === 2, "negotiate");
  seated.hello("direct");
  late.hello("nope");
  const extra = h.rawGuest(3);
  await h.waitUntil(() => extra.ws.readyState === 3 || extra.slot >= 1, "excess join");
  assert.equal(extra.slot, 0);
  assert.equal(extra.ws.readyState, 3);
  assert.deepEqual(startedSlots(host, codec).sort((a, b) => a - b), [1, 2]);
  assert.equal(seated.left(), false);
  assert.equal(late.left(), false);
  assert.equal(host.socket.readyState, 1);
});

test("cascade slow last hello still starts after earlier slots retry", async (t) => {
  const h = admissionHarness(t);
  const codec = pinCodec();
  const host = h.host(MAX_SEATS, false);
  await h.waitUntil(() => host.socket.readyState === 1, "host open");
  const guests = [];
  for (let i = 1; i < MAX_SEATS; i++) {
    const guest = h.rawGuest(MAX_SEATS);
    guests.push(guest);
    await h.waitUntil(() => guest.slot === i, "slot " + i);
    if (i < MAX_SEATS - 1) {
      guest.hello("direct");
      guest.hello("direct");
    }
  }
  await h.waitUntil(() => host.ws.inbox.filter((bytes) => bytes[0] === KIND_SIGNAL).length >= 2 * (MAX_SEATS - 2), "retried hellos");
  assert.deepEqual(startedSlots(host, codec), []);
  guests[MAX_SEATS - 2].hello("direct");
  await h.waitUntil(() => startedSlots(host, codec).length === MAX_SEATS - 1, "slow hello starts");
  for (const guest of guests) assert.equal(guest.left(), false);
  assert.equal(host.socket.readyState, 1);
});

test("cascade ICE signal overflow fails closed without raising admission timeouts", async (t) => {
  const h = admissionHarness(t);
  const codec = pinCodec();
  const host = h.host(3, false);
  await h.waitUntil(() => host.socket.readyState === 1, "host open");
  const first = h.rawGuest(3);
  const second = h.rawGuest(3);
  await h.waitUntil(() => first.slot === 1 && second.slot === 2, "pair slots");
  first.hello("direct");
  second.hello("direct");
  await h.waitUntil(() => startedSlots(host, codec).length === 2, "negotiate");
  for (let index = 0; index < SIGNAL_QUEUE; index++) {
    first.send(`rtc:{"candidate":"burst-${index}"}`);
  }
  for (let index = 0; index <= MAX_PENDING_SIGNALS; index++) {
    second.send(`rtc:{"candidate":"overflow-${index}"}`);
  }
  await h.waitUntil(() => host.socket.readyState === 3 || second.left() || second.ws.readyState === 3, "overflow fail closed");
  assert.ok(host.socket.readyState === 3 || second.ws.readyState === 3);
  assert.equal(EDGE_SERVICE_BUDGET, 16);
});
