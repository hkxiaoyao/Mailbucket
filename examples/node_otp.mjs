#!/usr/bin/env node
/**
 * Minimal Mailbucket example using Node.js 18+ built-in APIs only (no npm deps).
 *
 * Usage:
 *   MAILBUCKET_URL=http://127.0.0.1:8090 MAILBUCKET_API_KEY=your-key node examples/node_otp.mjs
 */

const BASE_URL = (process.env.MAILBUCKET_URL || "http://127.0.0.1:8090").replace(/\/+$/, "");
const API_KEY = process.env.MAILBUCKET_API_KEY || "";
const PLATFORM = process.env.MAILBUCKET_PLATFORM || "";

async function createAccount() {
  const body = { strategy: "least_used", scopes: ["read", "seen"], expires_in: 3600 };
  if (PLATFORM) body.platform = PLATFORM;
  const resp = await fetch(`${BASE_URL}/v1/accounts`, {
    method: "POST",
    headers: { "X-API-Key": API_KEY, "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const doc = await resp.json();
  if (!resp.ok) throw new Error(`Create failed (${resp.status}): ${JSON.stringify(doc)}`);
  return doc.data;
}

async function waitViaSSE(address, token, timeoutMs = 60000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const url = `${BASE_URL}/v1/events?address=${encodeURIComponent(address)}`;
    const resp = await fetch(url, {
      headers: { Authorization: `Bearer ${token}`, Accept: "text/event-stream" },
      signal: ctrl.signal,
    });
    if (!resp.ok || !resp.body) throw new Error(`SSE HTTP ${resp.status}`);
    const reader = resp.body.getReader();
    const decoder = new TextDecoder();
    let buffer = "";
    let eventType = "";
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const lines = buffer.split("\n");
      buffer = lines.pop() || "";
      for (const raw of lines) {
        const line = raw.trim();
        if (!line || line.startsWith(":")) continue;
        if (line.startsWith("event:")) {
          eventType = line.slice(6).trim();
        } else if (line.startsWith("data:") && eventType === "message.received") {
          const ev = JSON.parse(line.slice(5).trim());
          console.log(`[SSE] New mail: ${ev.subject || ""} (id=${ev.message_id || ""})`);
          if (ev.code) return ev.code;
        }
      }
    }
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function waitViaPoll(address, token) {
  const url = `${BASE_URL}/v1/messages/next?address=${encodeURIComponent(address)}&wait=25`;
  const resp = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });
  if (resp.status === 204) return null;
  const doc = await resp.json();
  const msg = doc?.data?.message || {};
  console.log(`[Poll] New mail: ${msg.subject || ""}`);
  return msg.verificationCode || null;
}

if (!API_KEY) {
  console.error("Set MAILBUCKET_API_KEY first.");
  process.exit(1);
}

const account = await createAccount();
console.log(`Created mailbox: ${account.address} (domain=${account.domain})`);
console.log("Waiting for verification code via SSE (falls back to long-poll)...");

let code = null;
try {
  code = await waitViaSSE(account.address, account.token);
} catch (err) {
  console.log(`SSE ended (${err.message}), trying long-poll fallback...`);
  code = await waitViaPoll(account.address, account.token);
}

if (code) {
  console.log(`Verification code: ${code}`);
} else {
  console.log("No verification code received yet.");
  process.exit(1);
}
