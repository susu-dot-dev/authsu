import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import relay, { backoffSeconds, validateWebhookUrl } from "./index.js";

const originalFetch = globalThis.fetch;
const originalLog = console.log;
const originalError = console.error;

function makeBatch(specs) {
	const events = [];
	const messages = specs.map((spec) => ({
		id: spec.id,
		body: spec.body,
		attempts: spec.attempts,
		ack() {
			events.push({ type: "ack", id: spec.id });
		},
		retry(opts) {
			events.push({ type: "retry", id: spec.id, opts });
		},
	}));
	const batch = {
		messages,
		ackAll() {
			events.push({ type: "ackAll" });
		},
		retryAll() {
			events.push({ type: "retryAll" });
		},
	};
	return { batch, events };
}

function captureLogs() {
	const entries = [];
	console.log = (...args) => entries.push(args);
	console.error = (...args) => entries.push(args);
	return entries;
}

afterEach(() => {
	globalThis.fetch = originalFetch;
	console.log = originalLog;
	console.error = originalError;
});

describe("backoffSeconds", () => {
	it("grows exponentially and caps at 60 seconds", () => {
		const cases = [
			[0, 2],
			[1, 2],
			[2, 4],
			[3, 8],
			[4, 16],
			[5, 32],
			[6, 60],
			[20, 60],
			[undefined, 2],
		];
		for (const [attempts, expected] of cases) {
			assert.equal(backoffSeconds(attempts), expected);
		}
	});
});

describe("validateWebhookUrl", () => {
	it("accepts loopback http URLs only", () => {
		const allowed = [
			"http://localhost:9894/dev/authsu-sync",
			"http://127.0.0.1:9894/dev/authsu-sync",
			"http://[::1]:9894/dev/authsu-sync",
			"http://localhost/hook",
			"http://127.0.0.1",
			"http://[::1]",
		];
		for (const url of allowed) {
			assert.deepEqual(validateWebhookUrl(url), { ok: true, url }, url);
		}
	});

	it("refuses missing, malformed, https, obfuscated, and non-loopback targets", () => {
		const refused = [
			undefined,
			"",
			"   ",
			" http://localhost:9894/dev/authsu-sync",
			"http://localhost:9894/dev/authsu-sync ",
			"https://localhost:9894/dev/authsu-sync",
			"https://127.0.0.1:9894/dev/authsu-sync",
			"http://example.com:9894/dev/authsu-sync",
			"http://0.0.0.0:9894/dev/authsu-sync",
			"http://127.0.0.1.evil.com:9894/dev/authsu-sync",
			"http://localhost.evil.com:9894/dev/authsu-sync",
			"http://localhost.:9894/dev/authsu-sync",
			"http://127.1:9894/dev/authsu-sync",
			"http://0x7f000001:9894/dev/authsu-sync",
			"http://[::ffff:127.0.0.1]:9894/dev/authsu-sync",
			"http://localhost@evil.com/dev/authsu-sync",
			"http://user:pass@localhost:9894/dev/authsu-sync",
			"ftp://localhost:9894/dev/authsu-sync",
			"not-a-url",
		];
		for (const url of refused) {
			assert.equal(validateWebhookUrl(url).ok, false, String(url));
		}
	});
});

describe("queue handler", () => {
	it("forwards exact id, unmodified body string, and attempts without logging body", async () => {
		const logs = captureLogs();
		const jws = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c3JfMSJ9.sig-with-exact_bytes+padding==";
		let capturedRequest;
		globalThis.fetch = async (url, init) => {
			capturedRequest = { url, init };
			return new Response(JSON.stringify({ results: [{ action: "ack" }] }), {
				status: 200,
				headers: { "content-type": "application/json" },
			});
		};

		const { batch, events } = makeBatch([{ id: "msg-1", body: jws, attempts: 3 }]);
		const target = "http://localhost:9894/dev/authsu-sync";
		await relay.queue(batch, { SYNC_WEBHOOK_URL: target });

		assert.equal(capturedRequest.url, target);
		assert.equal(capturedRequest.init.method, "POST");
		assert.equal(capturedRequest.init.headers["content-type"], "application/json");
		assert.equal(capturedRequest.init.redirect, "manual");
		assert.deepEqual(JSON.parse(capturedRequest.init.body), {
			messages: [{ id: "msg-1", body: jws, attempts: 3 }],
		});
		assert.deepEqual(events, [{ type: "ack", id: "msg-1" }]);
		assert.equal(JSON.stringify(logs).includes(jws), false);
	});

	it("refuses non-loopback target without calling fetch and calls retryAll", async () => {
		const logs = captureLogs();
		let fetchCalled = false;
		globalThis.fetch = async () => {
			fetchCalled = true;
			return new Response("ok", { status: 200 });
		};

		const secretBody = "header.payload.signature-secret";
		const { batch, events } = makeBatch([{ id: "msg-2", body: secretBody, attempts: 1 }]);
		await relay.queue(batch, { SYNC_WEBHOOK_URL: "https://evil.example/hook" });

		assert.equal(fetchCalled, false);
		assert.deepEqual(events, [{ type: "retryAll" }]);
		assert.equal(JSON.stringify(logs).includes(secretBody), false);
	});

	it("applies mixed per-message ack, retry delaySeconds, fallback backoff, and unknown entries", async () => {
		captureLogs();
		globalThis.fetch = async () =>
			new Response(
				JSON.stringify({
					results: [
						{ action: "ack" },
						{ action: "retry", delaySeconds: 30 },
						{ action: "retry" },
						{ action: "retry", delaySeconds: 0 },
						{ action: "unknown" },
						null,
					],
				}),
				{ status: 200, headers: { "content-type": "application/json" } },
			);

		const { batch, events } = makeBatch([
			{ id: "m1", body: "a.b.c1", attempts: 1 },
			{ id: "m2", body: "a.b.c2", attempts: 1 },
			{ id: "m3", body: "a.b.c3", attempts: 3 },
			{ id: "m4", body: "a.b.c4", attempts: 2 },
			{ id: "m5", body: "a.b.c5", attempts: 4 },
			{ id: "m6", body: "a.b.c6", attempts: 10 },
		]);
		await relay.queue(batch, { SYNC_WEBHOOK_URL: "http://127.0.0.1:9894/dev/authsu-sync" });

		assert.deepEqual(events, [
			{ type: "ack", id: "m1" },
			{ type: "retry", id: "m2", opts: { delaySeconds: 30 } },
			{ type: "retry", id: "m3", opts: { delaySeconds: 8 } },
			{ type: "retry", id: "m4", opts: { delaySeconds: 4 } },
			{ type: "retry", id: "m5", opts: { delaySeconds: 16 } },
			{ type: "retry", id: "m6", opts: { delaySeconds: 60 } },
		]);
	});

	it("calls ackAll on plain 2xx responses without results", async () => {
		const responses = [
			() => new Response(null, { status: 204 }),
			() => new Response("accepted", { status: 202 }),
			() => new Response("", { status: 200 }),
			() => new Response("ok", { status: 200, headers: { "content-type": "text/plain" } }),
			() =>
				new Response(JSON.stringify({ ok: true }), {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
		];

		for (const makeResponse of responses) {
			captureLogs();
			globalThis.fetch = async () => makeResponse();
			const { batch, events } = makeBatch([{ id: "m1", body: "x.y.z", attempts: 1 }]);
			await relay.queue(batch, { SYNC_WEBHOOK_URL: "http://[::1]:9894/dev/authsu-sync" });
			assert.deepEqual(events, [{ type: "ackAll" }]);
		}
	});

	it("retries every message with bounded backoff on 5xx, 3xx, malformed results, and invalid JSON", async () => {
		const responses = [
			() => new Response("boom", { status: 503 }),
			() =>
				new Response(null, {
					status: 302,
					headers: { location: "https://evil.example/hook" },
				}),
			() =>
				new Response(JSON.stringify({ results: [{ action: "ack" }] }), {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
			() =>
				new Response(JSON.stringify({ results: "bad" }), {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
			() =>
				new Response("{not-json", {
					status: 200,
					headers: { "content-type": "application/json" },
				}),
		];

		for (const makeResponse of responses) {
			captureLogs();
			globalThis.fetch = async () => makeResponse();
			const { batch, events } = makeBatch([
				{ id: "m1", body: "x.y.z1", attempts: 1 },
				{ id: "m2", body: "x.y.z2", attempts: 12 },
			]);
			await relay.queue(batch, { SYNC_WEBHOOK_URL: "http://localhost:9894/dev/authsu-sync" });
			assert.deepEqual(events, [
				{ type: "retry", id: "m1", opts: { delaySeconds: 2 } },
				{ type: "retry", id: "m2", opts: { delaySeconds: 60 } },
			]);
		}
	});

	it("retries every message with backoff on network error", async () => {
		captureLogs();
		globalThis.fetch = async () => {
			throw new TypeError("fetch failed");
		};

		const { batch, events } = makeBatch([
			{ id: "m1", body: "x.y.z1", attempts: 2 },
			{ id: "m2", body: "x.y.z2", attempts: 5 },
		]);
		await relay.queue(batch, { SYNC_WEBHOOK_URL: "http://localhost:9894/dev/authsu-sync" });

		assert.deepEqual(events, [
			{ type: "retry", id: "m1", opts: { delaySeconds: 4 } },
			{ type: "retry", id: "m2", opts: { delaySeconds: 32 } },
		]);
	});

	it("aborts and retries every message with backoff on timeout", async (t) => {
		captureLogs();
		t.mock.timers.enable({ apis: ["setTimeout"] });
		let aborted = false;
		globalThis.fetch = (_url, init) =>
			new Promise((_resolve, reject) => {
				init.signal.addEventListener("abort", () => {
					aborted = true;
					reject(init.signal.reason);
				});
			});

		const { batch, events } = makeBatch([{ id: "m1", body: "x.y.z", attempts: 3 }]);
		const promise = relay.queue(batch, { SYNC_WEBHOOK_URL: "http://localhost:9894/dev/authsu-sync" });
		t.mock.timers.tick(10_000);
		await promise;

		assert.equal(aborted, true);
		assert.deepEqual(events, [{ type: "retry", id: "m1", opts: { delaySeconds: 8 } }]);
	});

	it("does nothing for an empty batch", async () => {
		let fetchCalled = false;
		globalThis.fetch = async () => {
			fetchCalled = true;
			return new Response("ok", { status: 200 });
		};
		const { batch, events } = makeBatch([]);
		await relay.queue(batch, { SYNC_WEBHOOK_URL: "" });
		assert.equal(fetchCalled, false);
		assert.deepEqual(events, []);
	});
});
