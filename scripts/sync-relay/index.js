const REQUEST_TIMEOUT_MS = 10_000;
const BASE_BACKOFF_SECONDS = 2;
const MAX_BACKOFF_SECONDS = 60;
const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);
// Refuse obfuscated loopback encodings (e.g., 127.1, hex, userinfo) before URL normalization.
const LOOPBACK_PREFIX_RE = /^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:[/?#]|$)/i;

export function backoffSeconds(attempts) {
	const count = typeof attempts === "number" && Number.isFinite(attempts) ? attempts : 1;
	return Math.min(BASE_BACKOFF_SECONDS * 2 ** Math.max(0, count - 1), MAX_BACKOFF_SECONDS);
}

export function validateWebhookUrl(raw) {
	if (typeof raw !== "string" || raw.length === 0) {
		return { ok: false, reason: "SYNC_WEBHOOK_URL is not set" };
	}
	if (raw.trim() !== raw || !LOOPBACK_PREFIX_RE.test(raw)) {
		return {
			ok: false,
			reason: "SYNC_WEBHOOK_URL must be an http:// URL targeting localhost, 127.0.0.1, or [::1]",
		};
	}

	let parsed;
	try {
		parsed = new URL(raw);
	} catch {
		return { ok: false, reason: "SYNC_WEBHOOK_URL is not a valid URL" };
	}

	if (
		parsed.protocol !== "http:" ||
		!LOOPBACK_HOSTS.has(parsed.hostname) ||
		parsed.username !== "" ||
		parsed.password !== ""
	) {
		return {
			ok: false,
			reason: "SYNC_WEBHOOK_URL must be an http:// URL targeting localhost, 127.0.0.1, or [::1]",
		};
	}

	return { ok: true, url: raw };
}

function retryAllWithBackoff(batch) {
	for (const message of batch.messages) {
		message.retry({ delaySeconds: backoffSeconds(message.attempts) });
	}
}

function settleBatchFromResults(messages, results) {
	let acked = 0;
	let retried = 0;
	for (let i = 0; i < messages.length; i += 1) {
		const message = messages[i];
		const entry = results[i];
		if (entry !== null && typeof entry === "object" && entry.action === "ack") {
			message.ack();
			acked += 1;
			continue;
		}
		if (entry !== null && typeof entry === "object" && entry.action === "retry") {
			const hasValidDelay =
				typeof entry.delaySeconds === "number" &&
				Number.isFinite(entry.delaySeconds) &&
				entry.delaySeconds > 0;
			const delaySeconds = hasValidDelay ? entry.delaySeconds : backoffSeconds(message.attempts);
			message.retry({ delaySeconds });
			retried += 1;
			continue;
		}
		message.retry({ delaySeconds: backoffSeconds(message.attempts) });
		retried += 1;
	}
	return { acked, retried };
}

export default {
	async queue(batch, env) {
		const messages = batch.messages ?? [];
		if (messages.length === 0) {
			return;
		}

		const ids = messages.map((message) => message.id);
		const target = validateWebhookUrl(env?.SYNC_WEBHOOK_URL);
		if (!target.ok) {
			console.error("sync-relay: refusing to deliver batch", {
				reason: target.reason,
				count: messages.length,
				ids,
			});
			batch.retryAll();
			return;
		}

		const payload = JSON.stringify({
			messages: messages.map((message) => ({
				id: message.id,
				body: message.body,
				attempts: message.attempts,
			})),
		});

		const controller = new AbortController();
		const timeoutId = setTimeout(
			() => controller.abort(new DOMException("request timeout", "AbortError")),
			REQUEST_TIMEOUT_MS,
		);

		let response;
		let responseText = "";
		try {
			response = await fetch(target.url, {
				method: "POST",
				headers: { "content-type": "application/json" },
				body: payload,
				redirect: "manual",
				signal: controller.signal,
			});

			if (!response.ok) {
				await response.body?.cancel().catch(() => {});
				console.error("sync-relay: webhook returned non-2xx; retrying batch with backoff", {
					status: response.status,
					count: messages.length,
					ids,
				});
				retryAllWithBackoff(batch);
				return;
			}

			if (response.status !== 200) {
				await response.body?.cancel().catch(() => {});
				batch.ackAll();
				console.log("sync-relay: delivered batch", {
					status: response.status,
					count: messages.length,
					acked: messages.length,
					retried: 0,
					ids,
				});
				return;
			}

			responseText = await response.text();
		} catch (err) {
			const reason = err?.name === "AbortError" ? "timeout" : (err?.name ?? "network_error");
			console.error("sync-relay: delivery failed; retrying batch with backoff", {
				reason,
				count: messages.length,
				ids,
			});
			retryAllWithBackoff(batch);
			return;
		} finally {
			clearTimeout(timeoutId);
		}

		if (responseText.trim() === "") {
			batch.ackAll();
			console.log("sync-relay: delivered batch", {
				status: 200,
				count: messages.length,
				acked: messages.length,
				retried: 0,
				ids,
			});
			return;
		}

		const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
		let parsed;
		try {
			parsed = JSON.parse(responseText);
		} catch {
			if (contentType.includes("application/json")) {
				console.error("sync-relay: webhook returned invalid JSON; retrying batch with backoff", {
					status: 200,
					count: messages.length,
					ids,
				});
				retryAllWithBackoff(batch);
				return;
			}
			batch.ackAll();
			console.log("sync-relay: delivered batch", {
				status: 200,
				count: messages.length,
				acked: messages.length,
				retried: 0,
				ids,
			});
			return;
		}

		if (
			parsed === null ||
			typeof parsed !== "object" ||
			Array.isArray(parsed) ||
			!Object.hasOwn(parsed, "results")
		) {
			batch.ackAll();
			console.log("sync-relay: delivered batch", {
				status: 200,
				count: messages.length,
				acked: messages.length,
				retried: 0,
				ids,
			});
			return;
		}

		if (!Array.isArray(parsed.results) || parsed.results.length !== messages.length) {
			console.error("sync-relay: malformed results length; retrying batch with backoff", {
				status: 200,
				count: messages.length,
				resultsCount: Array.isArray(parsed.results) ? parsed.results.length : typeof parsed.results,
				ids,
			});
			retryAllWithBackoff(batch);
			return;
		}

		const { acked, retried } = settleBatchFromResults(messages, parsed.results);
		console.log("sync-relay: delivered batch", {
			status: 200,
			count: messages.length,
			acked,
			retried,
			ids,
		});
	},
};
