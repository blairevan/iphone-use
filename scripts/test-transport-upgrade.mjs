/** Verify merged relay routing and socket ownership without external services. */
import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
const { Phone, route, default: worker } = await import(pathToFileURL(process.env.RELAY_TEST_MODULE).href);

globalThis.WebSocketRequestResponsePair = class {
  /** Supply the Cloudflare runtime's inert ping configuration fixture. */
  constructor(request, response) { this.request = request; this.response = response; }
};
const id = "0123456789abcdef0123456789abcdef";
assert.deepEqual(route(new URL(`https://relay.example/p/${id}/agent/status?q=1`)), {
  id, kind: "p", path: "/agent/status", prefix: `/p/${id}`,
});
assert.deepEqual(route(new URL(`https://${id}.relay.example/agent/status`)), {
  id, kind: "p", path: "/agent/status", prefix: "/",
});
assert.equal(route(new URL("https://relay.example/v1/devices")), null);
let calls = 0;
const env = { PHONES: {
  /** Preserve the exact per-phone durable object identity. */
  idFromName(name) { assert.equal(name, id); return name; },
  /** Record dispatch without creating a Cloudflare service. */
  get(name) { assert.equal(name, id); return { async fetch() { calls++; return new Response(null, { status: 204 }); } }; },
} };
assert.equal((await worker.fetch(new Request(`https://${id}.relay.example/agent/status`), env)).status, 204);
assert.equal(calls, 1);
assert.equal((await worker.fetch(new Request(`http://${id}.relay.example/agent/status`), env)).status, 403);
console.log("PASS: path and hostname routes share the phone object and enforce HTTPS");

const frames = [];
const tunnel = { send(text) { frames.push(JSON.parse(text)); } };
const stale = { send() { throw new Error("a stale socket must never receive this request"); } };
const phone = new Phone({
  setWebSocketAutoResponse() {}, getWebSockets() { return [tunnel]; },
  storage: { async get() {}, async put() {} },
}, {});
const abort = new AbortController();
const first = phone.fetch(new Request(`https://${id}.relay.example/agent/status`, { signal: abort.signal, headers: {
  "x-iphone-use-relay-ingress": "untrusted", "x-forwarded-prefix": "/untrusted",
  "cf-connecting-ip": "192.0.2.7",
} }));
await new Promise(resolve => setTimeout(resolve, 0));
const req = frames.find(f => f.t === "req");
assert.ok(Number.isInteger(req.id) && req.id > 0 && req.id <= 0xffffffff);
assert.equal(Object.fromEntries(req.h)["x-iphone-use-relay-ingress"], undefined);
assert.equal(Object.fromEntries(req.h)["x-forwarded-prefix"], "/");
assert.equal(req.source, "192.0.2.7");
let resolved = false;
first.then(() => { resolved = true; });
await phone.webSocketMessage(stale, JSON.stringify({ t: "res", id: req.id, s: 204 }));
await new Promise(resolve => setTimeout(resolve, 0));
assert.equal(resolved, false);
await phone.webSocketMessage(tunnel, JSON.stringify({ t: "res", id: req.id, s: 204 }));
assert.equal((await first).status, 204);
await phone.webSocketMessage(tunnel, JSON.stringify({ t: "end", id: req.id }));
console.log("PASS: only the owning tunnel can answer a request and internal ingress cannot be forged");

const stopped = new AbortController();
const pending = phone.fetch(new Request(`https://relay.example/p/${id}/agent/status`, { signal: stopped.signal }));
await new Promise(resolve => setTimeout(resolve, 0));
const second = frames.filter(f => f.t === "req").at(-1);
stopped.abort();
assert.equal((await pending).status, 499);
assert.deepEqual(frames.at(-1), { t: "cancel", id: second.id });
await phone.webSocketMessage(tunnel, JSON.stringify({ t: "res", id: second.id, s: 200 }));
await phone.webSocketMessage(tunnel, JSON.stringify({ t: "end", id: second.id }));
const offline = phone.fetch(new Request(`https://relay.example/p/${id}/agent/status`));
await new Promise(resolve => setTimeout(resolve, 0));
await phone.webSocketError(tunnel);
assert.equal((await offline).status, 502);
console.log("PASS: cancellation and disconnection resolve callers and late frames stay discarded");
