// The dashboard page's way to the engine's v1 API (engine SDK M2, DEC-283): the TypeScript client's Node-free core
// (`/sdk/core/core.js`, served by the engine itself) over the browser's own fetch.
//
//   import { engine } from "/v1-client.js";
//   const page = await engine().findings.recent({ limit: 20 });
//
// WHY the page derives the bearer itself: on v1 the raw change token is not a credential; every owner program shows
// the bearer HMAC-SHA256(token, "blackbox-bearer/v1") instead. The page already holds the token (`/api/session`,
// behind the paired browser's cookie, FIX-0938) for every change it makes today, so deriving the bearer gives it
// nothing new. The engine served this page, so its origin IS the engine: no identity proof is needed here (the
// connection rule's proof is for programs that find the engine by its port). The browser boundary still checks
// Host and Origin on /api/v1; nothing here enables CORS.
import { Agents, Approvals, Findings, Jobs, OwnerThreats, Permissions, Protection, Settings, Shields, fromAnswer, HELD }
  from "/sdk/core/core.js";

const BEARER_CONTEXT = "blackbox-bearer/v1";
let bearerPromise = null;

function hex(buffer) {
  return Array.from(new Uint8Array(buffer), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function bearerFrom(token) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(token), { name: "HMAC", hash: "SHA-256" }, false,
                                            ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, encoder.encode(BEARER_CONTEXT)));
}

function bearer() {
  if (!bearerPromise) {
    bearerPromise = fetch("/api/session", { credentials: "same-origin", headers: { Accept: "application/json" } })
      .then((answer) => (answer.ok ? answer.json() : Promise.reject(new Error(`no session (HTTP ${answer.status})`))))
      .then((session) => (session && session.token ? bearerFrom(session.token) : Promise.reject(new Error("no session"))))
      .catch((error) => { bearerPromise = null; throw error; });   // asked again next time (a browser paired later)
  }
  return bearerPromise;
}

/** How long a request may run: a long-poll is given the seconds it asked the engine to wait and a margin, any other
 * PLAIN_TIMEOUT_MS. WHY: the agents screen's live view waits up to 25 s for the next change, and a flat 10 s cut it off
 * as a failure on every quiet poll. */
const PLAIN_TIMEOUT_MS = 10000;
const WAIT_MARGIN_MS = 10000;
/** The longest the engine holds a long-poll (engine.instances.MAX_WAIT_SECONDS): a longer wait is never armed. */
const MAX_WAIT_SECONDS = 25;
function timeoutFor(query) {
  const wait = Math.min(Number(query && query.wait), MAX_WAIT_SECONDS);
  return wait > 0 ? wait * 1000 + WAIT_MARGIN_MS : PLAIN_TIMEOUT_MS;
}

/** The Requester the core namespaces call: same origin, the bearer, the error envelope as the client's errors. */
export const requester = {
  async request(method, path, options = {}) {
    const query = options.query && Object.keys(options.query).length ? "?" + new URLSearchParams(options.query) : "";
    const headers = { Accept: "application/json", "X-Blackbox-Token": await bearer() };
    if (options.body !== undefined) headers["content-type"] = "application/json";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs || timeoutFor(options.query));
    try {
      const answer = await fetch(path + query, { method, headers, credentials: "same-origin", signal: controller.signal,
                                                 body: options.body === undefined ? undefined : JSON.stringify(options.body) });
      const text = await answer.text();
      const body = text ? JSON.parse(text) : null;
      const requestId = answer.headers.get("X-Request-Id") || "";
      if (answer.status >= 300 && answer.status !== HELD) throw fromAnswer(answer.status, body, location.origin, requestId);
      return { status: answer.status, body, requestId };
    } finally {
      clearTimeout(timer);
    }
  },
};

let namespaces = null;

/** The engine's v1 namespaces for this page (one set, built once). */
export function engine() {
  if (!namespaces) {
    namespaces = {
      findings: new Findings(requester), approvals: new Approvals(requester), agents: new Agents(requester),
      shields: new Shields(requester), threats: new OwnerThreats(requester), permissions: new Permissions(requester),
      personStop: new Protection(requester), settings: new Settings(requester), jobs: new Jobs(requester),
    };
  }
  return namespaces;
}
