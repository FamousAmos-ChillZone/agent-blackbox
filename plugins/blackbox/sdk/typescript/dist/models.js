// The engine SDK's records and route scopes, as the TypeScript client receives them.
//
// GENERATED from the engine's public records and route table (plugins/blackbox/engine) by
// `python -m plugins.blackbox.engine.contract`. Do not edit: change the source and regenerate.
export const ROUTES = [
    { method: "GET", path: "/api/v1/health", operation: "health.get", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false },
    { method: "POST", path: "/api/v1/check", operation: "check.run", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/findings", operation: "findings.recent", scopes: ["owner", "agent"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/findings/{id}", operation: "findings.get", scopes: ["owner", "agent"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/events", operation: "events.read", scopes: ["owner", "agent"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/approvals", operation: "approvals.waiting", scopes: ["owner"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/approvals/{id}", operation: "approvals.get", scopes: ["owner"], changes: false, mayHold: false },
    { method: "POST", path: "/api/v1/approvals/{id}/answer", operation: "approvals.answer", scopes: ["owner"], changes: true, mayHold: false },
    { method: "GET", path: "/api/v1/permissions", operation: "permissions.list", scopes: ["owner", "agent"], changes: false, mayHold: false },
    { method: "POST", path: "/api/v1/permissions", operation: "permissions.set", scopes: ["owner"], changes: true, mayHold: true },
    { method: "GET", path: "/api/v1/asks", operation: "permissions.requests", scopes: ["owner", "agent"], changes: false, mayHold: false },
    { method: "POST", path: "/api/v1/asks", operation: "permissions.request", scopes: ["agent"], changes: true, mayHold: false },
    { method: "POST", path: "/api/v1/asks/{id}/answer", operation: "permissions.answer", scopes: ["owner"], changes: true, mayHold: true },
    { method: "GET", path: "/api/v1/agents", operation: "agents.list", scopes: ["owner"], changes: false, mayHold: false },
    { method: "POST", path: "/api/v1/agents/{id}/protection", operation: "agents.protect", scopes: ["owner"], changes: true, mayHold: true },
    { method: "POST", path: "/api/v1/agents/rescan", operation: "agents.rescan", scopes: ["owner"], changes: true, mayHold: false },
    { method: "GET", path: "/api/v1/shields", operation: "shields.list", scopes: ["owner"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/shields/{id}", operation: "shields.get", scopes: ["owner"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/shields/network-shield/ssh", operation: "shields.network.ssh", scopes: ["owner"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/shields/network-shield/freeze", operation: "shields.network.freeze", scopes: ["owner"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/threats", operation: "threats.status", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/threats/lookup", operation: "threats.lookup", scopes: ["owner", "agent"], changes: false, mayHold: false },
    { method: "POST", path: "/api/v1/threats/sync", operation: "threats.sync", scopes: ["owner"], changes: true, mayHold: false },
    { method: "GET", path: "/api/v1/jobs/{id}", operation: "jobs.get", scopes: ["owner"], changes: false, mayHold: false },
    { method: "POST", path: "/api/v1/hooks/event", operation: "hooks.event", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false },
    { method: "GET", path: "/api/v1/settings", operation: "settings.get", scopes: ["owner"], changes: false, mayHold: false },
    { method: "POST", path: "/api/v1/settings", operation: "settings.update", scopes: ["owner"], changes: true, mayHold: true },
];
