// The TypeScript client's decoders: one per record, from a v1 answer's JSON to the record (`models.ts`).
//
// GENERATED from the engine's public records (plugins/blackbox/engine) by `python -m plugins.blackbox.engine.contract`.
// Do not edit: change the source and regenerate.

import { EngineError } from "./errors.ts";
import type * as m from "./models.ts";

type Json = Record<string, unknown>;

function fields(body: unknown): Json {
  return body !== null && typeof body === "object" && !Array.isArray(body) ? body as Json : {};
}

function need(d: Json, name: string, record: string): unknown {
  if (!(name in d)) throw new EngineError(`the engine's ${record} has no ${name}`);
  return d[name];
}

function nested(value: unknown, decode: (body: unknown) => unknown): unknown {
  if (Array.isArray(value)) return value.map(decode);
  return value !== null && typeof value === "object" ? decode(value) : value;
}

export function decodeHealth(body: unknown): m.Health {
  const d = fields(body);
  return {
    ...d,
    "state": need(d, "state", "Health"),
    "api": "api" in d ? d["api"] : "",
    "engine_version": "engine_version" in d ? d["engine_version"] : "",
    "home": "home" in d ? d["home"] : "",
    "instance_id": "instance_id" in d ? d["instance_id"] : "",
    "proof": "proof" in d ? d["proof"] : null,
  } as unknown as m.Health;
}

export function decodeFinding(body: unknown): m.Finding {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "Finding"),
    "category": need(d, "category", "Finding"),
    "severity": need(d, "severity", "Finding"),
    "title": "title" in d ? d["title"] : "",
    "tier": "tier" in d ? d["tier"] : "custom",
    "confirmed": "confirmed" in d ? d["confirmed"] : false,
    "tool": "tool" in d ? d["tool"] : "",
    "kind": "kind" in d ? d["kind"] : null,
    "rule": "rule" in d ? d["rule"] : "",
    "advice": "advice" in d ? d["advice"] : "",
    "at": "at" in d ? d["at"] : null,
    "agent": "agent" in d ? d["agent"] : "",
    "project": "project" in d ? d["project"] : "",
    "matched": "matched" in d ? d["matched"] : "",
    "evidence": "evidence" in d ? d["evidence"] : "",
    "fields": "fields" in d ? d["fields"] : {},
    "key": "key" in d ? d["key"] : "",
    "blocking": "blocking" in d ? d["blocking"] : false,
    "rank": "rank" in d ? d["rank"] : 0,
    "event": "event" in d ? d["event"] : "",
    "decision": "decision" in d ? d["decision"] : "",
    "found_in": "found_in" in d ? d["found_in"] : "",
    "session": "session" in d ? d["session"] : "",
    "folder": "folder" in d ? d["folder"] : "",
    "after_install": "after_install" in d ? d["after_install"] : false,
    "occurrence": "occurrence" in d ? d["occurrence"] : "",
    "source": "source" in d ? d["source"] : "heuristic",
    "host_agent": "host_agent" in d ? d["host_agent"] : "",
  } as unknown as m.Finding;
}

export function decodeVerdict(body: unknown): m.Verdict {
  const d = fields(body);
  return {
    ...d,
    "decision": need(d, "decision", "Verdict"),
    "checked": "checked" in d ? d["checked"] : true,
    "reason": "reason" in d ? d["reason"] : "",
    "message": "message" in d ? d["message"] : "",
    "findings": "findings" in d ? nested(d["findings"], decodeFinding) : [],
    "overridden": "overridden" in d ? d["overridden"] : false,
    "ask_id": "ask_id" in d ? d["ask_id"] : null,
    "doc_url": "doc_url" in d ? d["doc_url"] : "",
  } as unknown as m.Verdict;
}

export function decodeCheckRequest(body: unknown): m.CheckRequest {
  const d = fields(body);
  return {
    ...d,
    "tool": need(d, "tool", "CheckRequest"),
    "args": "args" in d ? d["args"] : {},
    "cwd": "cwd" in d ? d["cwd"] : "",
    "agent": "agent" in d ? d["agent"] : null,
  } as unknown as m.CheckRequest;
}

export function decodeAskChoice(body: unknown): m.AskChoice {
  const d = fields(body);
  return {
    ...d,
    "choice": need(d, "choice", "AskChoice"),
    "label": "label" in d ? d["label"] : "",
  } as unknown as m.AskChoice;
}

export function decodeAsk(body: unknown): m.Ask {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "Ask"),
    "agent": need(d, "agent", "Ask"),
    "capability": need(d, "capability", "Ask"),
    "what": "what" in d ? d["what"] : "",
    "state": "state" in d ? d["state"] : "waiting",
    "asked_at": "asked_at" in d ? d["asked_at"] : 0.0,
    "detail": "detail" in d ? d["detail"] : "",
    "answers": "answers" in d ? nested(d["answers"], decodeAskChoice) : [],
    "default": "default" in d ? d["default"] : "",
    "project_choice": "project_choice" in d ? d["project_choice"] : "",
  } as unknown as m.Ask;
}

export function decodeAskRequest(body: unknown): m.AskRequest {
  const d = fields(body);
  return {
    ...d,
    "capability": need(d, "capability", "AskRequest"),
    "what": "what" in d ? d["what"] : "",
    "reason": "reason" in d ? d["reason"] : "",
  } as unknown as m.AskRequest;
}

export function decodeAskAnswer(body: unknown): m.AskAnswer {
  const d = fields(body);
  return {
    ...d,
    "answer": need(d, "answer", "AskAnswer"),
    "project": "project" in d ? d["project"] : false,
  } as unknown as m.AskAnswer;
}

export function decodeApproval(body: unknown): m.Approval {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "Approval"),
    "summary": "summary" in d ? d["summary"] : "",
    "state": "state" in d ? d["state"] : "waiting",
    "expires_at": "expires_at" in d ? d["expires_at"] : 0.0,
    "reasons": "reasons" in d ? d["reasons"] : [],
    "route": "route" in d ? d["route"] : "",
    "body_sha256": "body_sha256" in d ? d["body_sha256"] : "",
  } as unknown as m.Approval;
}

export function decodeApprovalAnswer(body: unknown): m.ApprovalAnswer {
  const d = fields(body);
  return {
    ...d,
    "approve": need(d, "approve", "ApprovalAnswer"),
    "proof": need(d, "proof", "ApprovalAnswer"),
  } as unknown as m.ApprovalAnswer;
}

export function decodeApprovalChallenge(body: unknown): m.ApprovalChallenge {
  const d = fields(body);
  return {
    ...d,
    "nonce": need(d, "nonce", "ApprovalChallenge"),
    "folder": need(d, "folder", "ApprovalChallenge"),
  } as unknown as m.ApprovalChallenge;
}

export function decodePermission(body: unknown): m.Permission {
  const d = fields(body);
  return {
    ...d,
    "capability": need(d, "capability", "Permission"),
    "mode": need(d, "mode", "Permission"),
    "agent": "agent" in d ? d["agent"] : null,
    "project": "project" in d ? d["project"] : null,
  } as unknown as m.Permission;
}

export function decodePermissionChange(body: unknown): m.PermissionChange {
  const d = fields(body);
  return {
    ...d,
    "capability": need(d, "capability", "PermissionChange"),
    "mode": need(d, "mode", "PermissionChange"),
    "agents": "agents" in d ? d["agents"] : [],
    "project": "project" in d ? d["project"] : null,
  } as unknown as m.PermissionChange;
}

export function decodeShieldRow(body: unknown): m.ShieldRow {
  const d = fields(body);
  return {
    ...d,
    "icon": "icon" in d ? d["icon"] : "",
    "state": "state" in d ? d["state"] : "",
    "text": "text" in d ? d["text"] : "",
    "sub": "sub" in d ? d["sub"] : "",
    "logo": "logo" in d ? d["logo"] : "",
  } as unknown as m.ShieldRow;
}

export function decodeShieldSection(body: unknown): m.ShieldSection {
  const d = fields(body);
  return {
    ...d,
    "title": "title" in d ? d["title"] : "",
    "help": "help" in d ? d["help"] : "",
    "rows": "rows" in d ? nested(d["rows"], decodeShieldRow) : [],
  } as unknown as m.ShieldSection;
}

export function decodeShieldOption(body: unknown): m.ShieldOption {
  const d = fields(body);
  return {
    ...d,
    "name": need(d, "name", "ShieldOption"),
    "values": "values" in d ? d["values"] : [],
  } as unknown as m.ShieldOption;
}

export function decodeShieldStatus(body: unknown): m.ShieldStatus {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "ShieldStatus"),
    "name": "name" in d ? d["name"] : "",
    "enabled": "enabled" in d ? d["enabled"] : false,
    "blocking": "blocking" in d ? d["blocking"] : false,
    "tagline": "tagline" in d ? d["tagline"] : "",
    "beta": "beta" in d ? d["beta"] : false,
    "claims": "claims" in d ? d["claims"] : [],
    "options": "options" in d ? nested(d["options"], decodeShieldOption) : [],
    "problems": "problems" in d ? d["problems"] : [],
    "sections": "sections" in d ? nested(d["sections"], decodeShieldSection) : [],
    "page": "page" in d ? d["page"] : "",
  } as unknown as m.ShieldStatus;
}

export function decodeSshKey(body: unknown): m.SshKey {
  const d = fields(body);
  return {
    ...d,
    "user": need(d, "user", "SshKey"),
    "fingerprint": need(d, "fingerprint", "SshKey"),
    "key_type": "key_type" in d ? d["key_type"] : "",
    "comment": "comment" in d ? d["comment"] : "",
    "approved": "approved" in d ? d["approved"] : false,
    "cert_authority": "cert_authority" in d ? d["cert_authority"] : false,
  } as unknown as m.SshKey;
}

export function decodeSshLogin(body: unknown): m.SshLogin {
  const d = fields(body);
  return {
    ...d,
    "direction": "direction" in d ? d["direction"] : "in",
    "remote_ip": "remote_ip" in d ? d["remote_ip"] : "",
    "user": "user" in d ? d["user"] : "",
    "program": "program" in d ? d["program"] : "",
    "method": "method" in d ? d["method"] : "",
    "approved": "approved" in d ? d["approved"] : null,
  } as unknown as m.SshLogin;
}

export function decodeSshUnreadable(body: unknown): m.SshUnreadable {
  const d = fields(body);
  return {
    ...d,
    "shown": need(d, "shown", "SshUnreadable"),
    "why": "why" in d ? d["why"] : "",
    "text": "text" in d ? d["text"] : "",
  } as unknown as m.SshUnreadable;
}

export function decodeSshNote(body: unknown): m.SshNote {
  const d = fields(body);
  return {
    ...d,
    "at": need(d, "at", "SshNote"),
    "text": "text" in d ? d["text"] : "",
    "kind": "kind" in d ? d["kind"] : "",
  } as unknown as m.SshNote;
}

export function decodeSshControl(body: unknown): m.SshControl {
  const d = fields(body);
  return {
    ...d,
    "supported": "supported" in d ? d["supported"] : false,
    "error": "error" in d ? d["error"] : "",
    "in_effect": "in_effect" in d ? d["in_effect"] : null,
    "fresh": "fresh" in d ? d["fresh"] : false,
  } as unknown as m.SshControl;
}

export function decodeSshOrganisation(body: unknown): m.SshOrganisation {
  const d = fields(body);
  return {
    ...d,
    "name": need(d, "name", "SshOrganisation"),
    "level": "level" in d ? d["level"] : null,
  } as unknown as m.SshOrganisation;
}

export function decodeFreezeStatus(body: unknown): m.FreezeStatus {
  const d = fields(body);
  return {
    ...d,
    "frozen": "frozen" in d ? d["frozen"] : false,
    "since": "since" in d ? d["since"] : null,
    "reason": "reason" in d ? d["reason"] : "",
    "level": "level" in d ? d["level"] : "",
    "organisation": "organisation" in d ? d["organisation"] : "",
    "in_effect": "in_effect" in d ? d["in_effect"] : false,
  } as unknown as m.FreezeStatus;
}

export function decodeSshAccessStatus(body: unknown): m.SshAccessStatus {
  const d = fields(body);
  return {
    ...d,
    "enabled": "enabled" in d ? d["enabled"] : false,
    "sessions": "sessions" in d ? d["sessions"] : 0,
    "keys_waiting": "keys_waiting" in d ? d["keys_waiting"] : 0,
    "level": "level" in d ? d["level"] : "",
    "effective_level": "effective_level" in d ? d["effective_level"] : "",
    "levels": "levels" in d ? d["levels"] : [],
    "organisation": "organisation" in d ? nested(d["organisation"], decodeSshOrganisation) : null,
    "refused": "refused" in d ? d["refused"] : "",
    "control": "control" in d ? nested(d["control"], decodeSshControl) : decodeSshControl({}),
    "keys_complete": "keys_complete" in d ? d["keys_complete"] : true,
    "keys_reason": "keys_reason" in d ? d["keys_reason"] : "",
    "keys": "keys" in d ? nested(d["keys"], decodeSshKey) : [],
    "own_approvals": "own_approvals" in d ? d["own_approvals"] : [],
    "unreadable": "unreadable" in d ? nested(d["unreadable"], decodeSshUnreadable) : [],
    "logins": "logins" in d ? nested(d["logins"], decodeSshLogin) : [],
    "recent": "recent" in d ? nested(d["recent"], decodeSshNote) : [],
    "freeze": "freeze" in d ? nested(d["freeze"], decodeFreezeStatus) : null,
  } as unknown as m.SshAccessStatus;
}

export function decodeProtectionState(body: unknown): m.ProtectionState {
  const d = fields(body);
  return {
    ...d,
    "stopped": "stopped" in d ? d["stopped"] : false,
    "since": "since" in d ? d["since"] : null,
  } as unknown as m.ProtectionState;
}

export function decodeProtectionChange(body: unknown): m.ProtectionChange {
  const d = fields(body);
  return {
    ...d,
    "stopped": need(d, "stopped", "ProtectionChange"),
  } as unknown as m.ProtectionChange;
}

export function decodeListingAccepted(body: unknown): m.ListingAccepted {
  const d = fields(body);
  return {
    ...d,
    "accepted": "accepted" in d ? d["accepted"] : 0,
    "still_listed": "still_listed" in d ? d["still_listed"] : 0,
  } as unknown as m.ListingAccepted;
}

export function decodeThreatStatus(body: unknown): m.ThreatStatus {
  const d = fields(body);
  return {
    ...d,
    "state": need(d, "state", "ThreatStatus"),
    "verified_rules": "verified_rules" in d ? d["verified_rules"] : 0,
    "community_rules": "community_rules" in d ? d["community_rules"] : 0,
    "last_sync": "last_sync" in d ? d["last_sync"] : null,
  } as unknown as m.ThreatStatus;
}

export function decodeThreatMatch(body: unknown): m.ThreatMatch {
  const d = fields(body);
  return {
    ...d,
    "value": need(d, "value", "ThreatMatch"),
    "found": "found" in d ? d["found"] : false,
    "tier": "tier" in d ? d["tier"] : null,
    "category": "category" in d ? d["category"] : null,
    "severity": "severity" in d ? d["severity"] : null,
    "title": "title" in d ? d["title"] : null,
  } as unknown as m.ThreatMatch;
}

export function decodeNotificationPolicy(body: unknown): m.NotificationPolicy {
  const d = fields(body);
  return {
    ...d,
    "enabled": "enabled" in d ? d["enabled"] : true,
    "security": "security" in d ? d["security"] : true,
    "lifecycle": "lifecycle" in d ? d["lifecycle"] : false,
    "digest": "digest" in d ? d["digest"] : false,
  } as unknown as m.NotificationPolicy;
}

export function decodeSettings(body: unknown): m.Settings {
  const d = fields(body);
  return {
    ...d,
    "mode": need(d, "mode", "Settings"),
    "block_severity": "block_severity" in d ? d["block_severity"] : "critical",
    "notifications": "notifications" in d ? nested(d["notifications"], decodeNotificationPolicy) : decodeNotificationPolicy({}),
    "conversation_text": "conversation_text" in d ? d["conversation_text"] : "off",
    "conversation_text_until": "conversation_text_until" in d ? d["conversation_text_until"] : null,
    "auto_attach": "auto_attach" in d ? d["auto_attach"] : null,
    "record_prompt_text": "record_prompt_text" in d ? d["record_prompt_text"] : false,
    "history_days": "history_days" in d ? d["history_days"] : 30,
  } as unknown as m.Settings;
}

export function decodeSettingsChange(body: unknown): m.SettingsChange {
  const d = fields(body);
  return {
    ...d,
    "mode": "mode" in d ? d["mode"] : null,
    "block_severity": "block_severity" in d ? d["block_severity"] : null,
    "notifications": "notifications" in d ? nested(d["notifications"], decodeNotificationPolicy) : null,
    "conversation_text": "conversation_text" in d ? d["conversation_text"] : null,
    "auto_attach": "auto_attach" in d ? d["auto_attach"] : null,
    "record_prompt_text": "record_prompt_text" in d ? d["record_prompt_text"] : null,
    "history_days": "history_days" in d ? d["history_days"] : null,
  } as unknown as m.SettingsChange;
}

export function decodeEvent(body: unknown): m.Event {
  const d = fields(body);
  return {
    ...d,
    "cursor": need(d, "cursor", "Event"),
    "kind": need(d, "kind", "Event"),
    "at": "at" in d ? d["at"] : 0.0,
    "ref": "ref" in d ? d["ref"] : "",
    "summary": "summary" in d ? d["summary"] : "",
    "gap_from": "gap_from" in d ? d["gap_from"] : null,
    "gap_to": "gap_to" in d ? d["gap_to"] : null,
  } as unknown as m.Event;
}

export function decodeJob(body: unknown): m.Job {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "Job"),
    "kind": "kind" in d ? d["kind"] : "",
    "state": "state" in d ? d["state"] : "running",
    "started_at": "started_at" in d ? d["started_at"] : 0.0,
    "finished_at": "finished_at" in d ? d["finished_at"] : null,
    "error_code": "error_code" in d ? d["error_code"] : null,
    "progress": "progress" in d ? d["progress"] : null,
    "message": "message" in d ? d["message"] : "",
  } as unknown as m.Job;
}

export function decodeHookAnswer(body: unknown): m.HookAnswer {
  const d = fields(body);
  return {
    ...d,
    "decision": "decision" in d ? d["decision"] : "",
    "message": "message" in d ? d["message"] : "",
    "note": "note" in d ? d["note"] : "",
    "recorded": "recorded" in d ? d["recorded"] : false,
  } as unknown as m.HookAnswer;
}

export function decodeErrorBody(body: unknown): m.ErrorBody {
  const d = fields(body);
  return {
    ...d,
    "code": need(d, "code", "ErrorBody"),
    "message": "message" in d ? d["message"] : "",
    "doc_url": "doc_url" in d ? d["doc_url"] : "",
    "request_id": "request_id" in d ? d["request_id"] : "",
    "retryable": "retryable" in d ? d["retryable"] : false,
    "details": "details" in d ? d["details"] : {},
    "param": "param" in d ? d["param"] : "",
  } as unknown as m.ErrorBody;
}

export function decodeAgent(body: unknown): m.Agent {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "Agent"),
    "name": "name" in d ? d["name"] : "",
    "installed": "installed" in d ? d["installed"] : false,
    "protected": "protected" in d ? d["protected"] : false,
    "custom": "custom" in d ? d["custom"] : false,
    "kind": "kind" in d ? d["kind"] : "",
    "folder": "folder" in d ? d["folder"] : "",
    "reason": "reason" in d ? d["reason"] : "",
  } as unknown as m.Agent;
}

export function decodeAgentProtection(body: unknown): m.AgentProtection {
  const d = fields(body);
  return {
    ...d,
    "on": need(d, "on", "AgentProtection"),
  } as unknown as m.AgentProtection;
}

export function decodeAgentAction(body: unknown): m.AgentAction {
  const d = fields(body);
  return {
    ...d,
    "at": need(d, "at", "AgentAction"),
    "kind": "kind" in d ? d["kind"] : "",
    "tool": "tool" in d ? d["tool"] : "",
    "what": "what" in d ? d["what"] : "",
    "verdict": "verdict" in d ? d["verdict"] : "",
    "reason": "reason" in d ? d["reason"] : "",
    "late": "late" in d ? d["late"] : false,
    "entry_id": "entry_id" in d ? d["entry_id"] : "",
  } as unknown as m.AgentAction;
}

export function decodeAgentInstance(body: unknown): m.AgentInstance {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "AgentInstance"),
    "agent": need(d, "agent", "AgentInstance"),
    "kind": need(d, "kind", "AgentInstance"),
    "status": need(d, "status", "AgentInstance"),
    "started": "started" in d ? d["started"] : 0.0,
    "last": "last" in d ? d["last"] : 0.0,
    "ended": "ended" in d ? d["ended"] : null,
    "end_reason": "end_reason" in d ? d["end_reason"] : "",
    "parent": "parent" in d ? d["parent"] : "",
    "sub_agents": "sub_agents" in d ? d["sub_agents"] : [],
    "project": "project" in d ? d["project"] : "",
    "task": "task" in d ? d["task"] : "",
    "model": "model" in d ? d["model"] : "",
    "launch": "launch" in d ? d["launch"] : "",
    "protection": "protection" in d ? d["protection"] : "hooks",
    "protection_label": "protection_label" in d ? d["protection_label"] : "",
    "waiting_for": "waiting_for" in d ? d["waiting_for"] : "",
    "checked": "checked" in d ? d["checked"] : 0,
    "refused": "refused" in d ? d["refused"] : 0,
    "flagged": "flagged" in d ? d["flagged"] : 0,
    "too_late": "too_late" in d ? d["too_late"] : 0,
    "last_action": "last_action" in d ? d["last_action"] : "",
    "root_note": "root_note" in d ? d["root_note"] : "",
    "type": "type" in d ? d["type"] : "",
    "prompts": "prompts" in d ? d["prompts"] : 0,
    "latest_action": "latest_action" in d ? nested(d["latest_action"], decodeAgentAction) : null,
    "cwd": "cwd" in d ? d["cwd"] : "",
    "profile": "profile" in d ? d["profile"] : "",
    "agent_name": "agent_name" in d ? d["agent_name"] : "",
  } as unknown as m.AgentInstance;
}

export function decodeAgentCoverage(body: unknown): m.AgentCoverage {
  const d = fields(body);
  return {
    ...d,
    "agent": need(d, "agent", "AgentCoverage"),
    "name": "name" in d ? d["name"] : "",
    "state": "state" in d ? d["state"] : "",
    "detail": "detail" in d ? d["detail"] : "",
    "last_event": "last_event" in d ? d["last_event"] : null,
    "events": "events" in d ? d["events"] : 0,
    "unprotected_runs": "unprotected_runs" in d ? d["unprotected_runs"] : 0,
  } as unknown as m.AgentCoverage;
}

export function decodeAgentProblem(body: unknown): m.AgentProblem {
  const d = fields(body);
  return {
    ...d,
    "kind": need(d, "kind", "AgentProblem"),
    "file": "file" in d ? d["file"] : "",
    "detail": "detail" in d ? d["detail"] : "",
    "fixable": "fixable" in d ? d["fixable"] : false,
  } as unknown as m.AgentProblem;
}

export function decodeAgentProfile(body: unknown): m.AgentProfile {
  const d = fields(body);
  return {
    ...d,
    "agent": need(d, "agent", "AgentProfile"),
    "home": need(d, "home", "AgentProfile"),
    "config": "config" in d ? d["config"] : "",
    "default": "default" in d ? d["default"] : true,
    "hooked": "hooked" in d ? d["hooked"] : false,
    "problems": "problems" in d ? nested(d["problems"], decodeAgentProblem) : [],
  } as unknown as m.AgentProfile;
}

export function decodeAgentProcess(body: unknown): m.AgentProcess {
  const d = fields(body);
  return {
    ...d,
    "pid": need(d, "pid", "AgentProcess"),
    "found": "found" in d ? d["found"] : false,
    "agent": "agent" in d ? d["agent"] : "",
    "instance": "instance" in d ? d["instance"] : "",
    "sub_agent": "sub_agent" in d ? d["sub_agent"] : "",
    "agent_pid": "agent_pid" in d ? d["agent_pid"] : 0,
    "folder": "folder" in d ? d["folder"] : "",
    "path": "path" in d ? d["path"] : "",
    "signer_kind": "signer_kind" in d ? d["signer_kind"] : "",
    "signer": "signer" in d ? d["signer"] : "",
    "team": "team" in d ? d["team"] : "",
    "verified": "verified" in d ? d["verified"] : null,
    "notarised": "notarised" in d ? d["notarised"] : false,
    "sandboxed": "sandboxed" in d ? d["sandboxed"] : null,
    "app_sandbox": "app_sandbox" in d ? d["app_sandbox"] : null,
  } as unknown as m.AgentProcess;
}

export function decodeAgentFacet(body: unknown): m.AgentFacet {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "AgentFacet"),
    "name": "name" in d ? d["name"] : "",
  } as unknown as m.AgentFacet;
}

export function decodeAgentHistoryFacets(body: unknown): m.AgentHistoryFacets {
  const d = fields(body);
  return {
    ...d,
    "agents": "agents" in d ? nested(d["agents"], decodeAgentFacet) : [],
    "projects": "projects" in d ? d["projects"] : [],
  } as unknown as m.AgentHistoryFacets;
}

export function decodeAgentInstructionFile(body: unknown): m.AgentInstructionFile {
  const d = fields(body);
  return {
    ...d,
    "path": need(d, "path", "AgentInstructionFile"),
    "scope": "scope" in d ? d["scope"] : "",
    "size": "size" in d ? d["size"] : 0,
    "modified": "modified" in d ? d["modified"] : 0.0,
    "text": "text" in d ? d["text"] : "",
    "truncated": "truncated" in d ? d["truncated"] : false,
  } as unknown as m.AgentInstructionFile;
}

export function decodeAgentScopeSettings(body: unknown): m.AgentScopeSettings {
  const d = fields(body);
  return {
    ...d,
    "path": need(d, "path", "AgentScopeSettings"),
    "scope": "scope" in d ? d["scope"] : "",
    "permission_mode": "permission_mode" in d ? d["permission_mode"] : "",
    "allowed": "allowed" in d ? d["allowed"] : [],
    "denied": "denied" in d ? d["denied"] : [],
    "env_names": "env_names" in d ? d["env_names"] : [],
    "model": "model" in d ? d["model"] : "",
    "blackbox_hooks": "blackbox_hooks" in d ? d["blackbox_hooks"] : 0,
    "other_hooks": "other_hooks" in d ? d["other_hooks"] : 0,
    "hooks_off": "hooks_off" in d ? d["hooks_off"] : false,
    "skips_prompts": "skips_prompts" in d ? d["skips_prompts"] : [],
    "unloadable": "unloadable" in d ? d["unloadable"] : [],
  } as unknown as m.AgentScopeSettings;
}

export function decodeAgentMcpServer(body: unknown): m.AgentMcpServer {
  const d = fields(body);
  return {
    ...d,
    "name": need(d, "name", "AgentMcpServer"),
    "source": "source" in d ? d["source"] : "",
    "launch": "launch" in d ? d["launch"] : "",
  } as unknown as m.AgentMcpServer;
}

export function decodeAgentProfileDetail(body: unknown): m.AgentProfileDetail {
  const d = fields(body);
  return {
    ...d,
    "agent": need(d, "agent", "AgentProfileDetail"),
    "name": "name" in d ? d["name"] : "",
    "home": "home" in d ? d["home"] : "",
    "project": "project" in d ? d["project"] : "",
    "program": "program" in d ? d["program"] : "",
    "version": "version" in d ? d["version"] : "",
    "signature": "signature" in d ? d["signature"] : "",
    "signer_kind": "signer_kind" in d ? d["signer_kind"] : "",
    "signer": "signer" in d ? d["signer"] : "",
    "team": "team" in d ? d["team"] : "",
    "verified": "verified" in d ? d["verified"] : null,
    "notarised": "notarised" in d ? d["notarised"] : false,
    "signature_pending": "signature_pending" in d ? d["signature_pending"] : false,
    "sessions_path": "sessions_path" in d ? d["sessions_path"] : "",
    "sessions_exist": "sessions_exist" in d ? d["sessions_exist"] : false,
    "running_flags": "running_flags" in d ? d["running_flags"] : [],
    "instructions": "instructions" in d ? nested(d["instructions"], decodeAgentInstructionFile) : [],
    "settings": "settings" in d ? nested(d["settings"], decodeAgentScopeSettings) : [],
    "mcp_servers": "mcp_servers" in d ? nested(d["mcp_servers"], decodeAgentMcpServer) : [],
    "definitions": "definitions" in d ? d["definitions"] : [],
    "risks": "risks" in d ? d["risks"] : [],
  } as unknown as m.AgentProfileDetail;
}

export function decodeAttachedAgent(body: unknown): m.AttachedAgent {
  const d = fields(body);
  return {
    ...d,
    "kind": need(d, "kind", "AttachedAgent"),
    "target": "target" in d ? d["target"] : "",
    "label": "label" in d ? d["label"] : "",
    "seq": "seq" in d ? d["seq"] : 0,
    "at": "at" in d ? d["at"] : 0.0,
  } as unknown as m.AttachedAgent;
}

export function decodeAgentAttachCoverage(body: unknown): m.AgentAttachCoverage {
  const d = fields(body);
  return {
    ...d,
    "auto_attach": "auto_attach" in d ? d["auto_attach"] : null,
    "unprotected": "unprotected" in d ? nested(d["unprotected"], decodeAttachedAgent) : [],
    "recent": "recent" in d ? nested(d["recent"], decodeAttachedAgent) : [],
  } as unknown as m.AgentAttachCoverage;
}

export function decodeAgentProtectAll(body: unknown): m.AgentProtectAll {
  const d = fields(body);
  return {
    ...d,
    "protected": "protected" in d ? d["protected"] : 0,
    "errors": "errors" in d ? d["errors"] : [],
  } as unknown as m.AgentProtectAll;
}

export function decodeConnectedAgent(body: unknown): m.ConnectedAgent {
  const d = fields(body);
  return {
    ...d,
    "kind": need(d, "kind", "ConnectedAgent"),
    "folder": "folder" in d ? d["folder"] : "",
    "label": "label" in d ? d["label"] : "",
    "active": "active" in d ? d["active"] : false,
    "findings": "findings" in d ? d["findings"] : 0,
    "local": "local" in d ? d["local"] : false,
    "blackbox_host": "blackbox_host" in d ? d["blackbox_host"] : false,
    "dashboard_managed": "dashboard_managed" in d ? d["dashboard_managed"] : false,
  } as unknown as m.ConnectedAgent;
}

export function decodeAgentUnprotectedRun(body: unknown): m.AgentUnprotectedRun {
  const d = fields(body);
  return {
    ...d,
    "pid": need(d, "pid", "AgentUnprotectedRun"),
    "agent": need(d, "agent", "AgentUnprotectedRun"),
    "name": "name" in d ? d["name"] : "",
    "launch": "launch" in d ? d["launch"] : "",
    "profile": "profile" in d ? d["profile"] : "",
    "started": "started" in d ? d["started"] : 0.0,
    "folder": "folder" in d ? d["folder"] : "",
    "reason": "reason" in d ? d["reason"] : "",
  } as unknown as m.AgentUnprotectedRun;
}

export function decodeConversationTurn(body: unknown): m.ConversationTurn {
  const d = fields(body);
  return {
    ...d,
    "role": "role" in d ? d["role"] : "user",
    "text": "text" in d ? d["text"] : "",
  } as unknown as m.ConversationTurn;
}

export function decodeFindingConversation(body: unknown): m.FindingConversation {
  const d = fields(body);
  return {
    ...d,
    "finding": "finding" in d ? nested(d["finding"], decodeFinding) : decodeFinding({}),
    "included": "included" in d ? d["included"] : false,
    "conversation": "conversation" in d ? nested(d["conversation"], decodeConversationTurn) : [],
    "tool_input": "tool_input" in d ? d["tool_input"] : "",
    "tool_result": "tool_result" in d ? d["tool_result"] : "",
    "truncated": "truncated" in d ? d["truncated"] : false,
  } as unknown as m.FindingConversation;
}

export function decodeKeptPrompt(body: unknown): m.KeptPrompt {
  const d = fields(body);
  return {
    ...d,
    "instance": need(d, "instance", "KeptPrompt"),
    "entry": need(d, "entry", "KeptPrompt"),
    "at": "at" in d ? d["at"] : 0.0,
    "text": "text" in d ? d["text"] : "",
  } as unknown as m.KeptPrompt;
}

export function decodeWatchSuggestion(body: unknown): m.WatchSuggestion {
  const d = fields(body);
  return {
    ...d,
    "suggested": "suggested" in d ? d["suggested"] : false,
    "kind": "kind" in d ? d["kind"] : "",
    "value": "value" in d ? d["value"] : "",
    "note": "note" in d ? d["note"] : "",
  } as unknown as m.WatchSuggestion;
}

export function decodeThreatRule(body: unknown): m.ThreatRule {
  const d = fields(body);
  return {
    ...d,
    "identifier": need(d, "identifier", "ThreatRule"),
    "tier": "tier" in d ? d["tier"] : "verified",
    "category": "category" in d ? d["category"] : "",
    "kind": "kind" in d ? d["kind"] : "",
    "description": "description" in d ? d["description"] : "",
    "references": "references" in d ? d["references"] : [],
    "ecosystem": "ecosystem" in d ? d["ecosystem"] : "",
    "package": "package" in d ? d["package"] : "",
    "version": "version" in d ? d["version"] : "",
    "fixed_version": "fixed_version" in d ? d["fixed_version"] : "",
    "owasp": "owasp" in d ? d["owasp"] : "",
    "tool": "tool" in d ? d["tool"] : "",
    "arg_shape": "arg_shape" in d ? d["arg_shape"] : "",
    "file_category": "file_category" in d ? d["file_category"] : "",
    "ioc_type": "ioc_type" in d ? d["ioc_type"] : "",
    "source_id": "source_id" in d ? d["source_id"] : "",
    "skill": "skill" in d ? d["skill"] : "",
    "skill_version": "skill_version" in d ? d["skill_version"] : "",
    "danger_shape": "danger_shape" in d ? d["danger_shape"] : "",
    "sources": "sources" in d ? d["sources"] : [],
    "contributor": "contributor" in d ? d["contributor"] : "",
    "modified": "modified" in d ? d["modified"] : "",
  } as unknown as m.ThreatRule;
}

export function decodeShieldEventFact(body: unknown): m.ShieldEventFact {
  const d = fields(body);
  return {
    ...d,
    "label": need(d, "label", "ShieldEventFact"),
    "value": "value" in d ? d["value"] : "",
    "mono": "mono" in d ? d["mono"] : false,
  } as unknown as m.ShieldEventFact;
}

export function decodeShieldEventStep(body: unknown): m.ShieldEventStep {
  const d = fields(body);
  return {
    ...d,
    "type": need(d, "type", "ShieldEventStep"),
    "at": "at" in d ? d["at"] : 0.0,
    "tool": "tool" in d ? d["tool"] : "",
    "label": "label" in d ? d["label"] : "",
    "result": "result" in d ? d["result"] : "",
    "threats": "threats" in d ? d["threats"] : [],
    "threat_titles": "threat_titles" in d ? d["threat_titles"] : [],
    "this": "this" in d ? d["this"] : false,
  } as unknown as m.ShieldEventStep;
}

export function decodeShieldEventSession(body: unknown): m.ShieldEventSession {
  const d = fields(body);
  return {
    ...d,
    "id": "id" in d ? d["id"] : "",
    "agent": "agent" in d ? d["agent"] : "",
    "model": "model" in d ? d["model"] : "",
    "start": "start" in d ? d["start"] : "",
    "end": "end" in d ? d["end"] : "",
    "status": "status" in d ? d["status"] : "",
    "steps": "steps" in d ? d["steps"] : 0,
  } as unknown as m.ShieldEventSession;
}

export function decodeShieldEvent(body: unknown): m.ShieldEvent {
  const d = fields(body);
  return {
    ...d,
    "at": need(d, "at", "ShieldEvent"),
    "identifier": need(d, "identifier", "ShieldEvent"),
    "title": "title" in d ? d["title"] : "",
    "severity": "severity" in d ? d["severity"] : "",
    "outcome": "outcome" in d ? d["outcome"] : "",
    "tool": "tool" in d ? d["tool"] : "",
    "command": "command" in d ? d["command"] : "",
    "asked": "asked" in d ? d["asked"] : "",
    "logo": "logo" in d ? d["logo"] : "",
    "story": "story" in d ? d["story"] : "",
    "session": "session" in d ? nested(d["session"], decodeShieldEventSession) : decodeShieldEventSession({}),
    "what_to_do": "what_to_do" in d ? d["what_to_do"] : [],
    "facts": "facts" in d ? nested(d["facts"], decodeShieldEventFact) : [],
    "timeline": "timeline" in d ? nested(d["timeline"], decodeShieldEventStep) : [],
    "event_id": "event_id" in d ? d["event_id"] : "",
  } as unknown as m.ShieldEvent;
}

export function decodeProtectedItem(body: unknown): m.ProtectedItem {
  const d = fields(body);
  return {
    ...d,
    "item": need(d, "item", "ProtectedItem"),
    "kind": need(d, "kind", "ProtectedItem"),
    "exists": "exists" in d ? d["exists"] : false,
    "hits": "hits" in d ? d["hits"] : 0,
    "built_in": "built_in" in d ? d["built_in"] : false,
    "enforced": "enforced" in d ? d["enforced"] : false,
  } as unknown as m.ProtectedItem;
}

export function decodeFileRefusal(body: unknown): m.FileRefusal {
  const d = fields(body);
  return {
    ...d,
    "at": need(d, "at", "FileRefusal"),
    "kind": need(d, "kind", "FileRefusal"),
    "item": need(d, "item", "FileRefusal"),
    "path": need(d, "path", "FileRefusal"),
    "route": "route" in d ? d["route"] : "",
    "agent": "agent" in d ? d["agent"] : "",
    "tool": "tool" in d ? d["tool"] : "",
    "decision": "decision" in d ? d["decision"] : "",
    "instance": "instance" in d ? d["instance"] : "",
    "sub_agent": "sub_agent" in d ? d["sub_agent"] : "",
  } as unknown as m.FileRefusal;
}

export function decodeFileChange(body: unknown): m.FileChange {
  const d = fields(body);
  return {
    ...d,
    "cursor": need(d, "cursor", "FileChange"),
    "at": need(d, "at", "FileChange"),
    "path": need(d, "path", "FileChange"),
    "kind": need(d, "kind", "FileChange"),
    "item": need(d, "item", "FileChange"),
    "scope": need(d, "scope", "FileChange"),
    "program": "program" in d ? d["program"] : "",
  } as unknown as m.FileChange;
}

export function decodeSandboxLayer(body: unknown): m.SandboxLayer {
  const d = fields(body);
  return {
    ...d,
    "layer": need(d, "layer", "SandboxLayer"),
    "enforced": need(d, "enforced", "SandboxLayer"),
    "note": "note" in d ? d["note"] : "",
  } as unknown as m.SandboxLayer;
}

export function decodeSandboxLaunch(body: unknown): m.SandboxLaunch {
  const d = fields(body);
  return {
    ...d,
    "launch": need(d, "launch", "SandboxLaunch"),
    "covered": "covered" in d ? d["covered"] : false,
    "how": "how" in d ? d["how"] : "",
  } as unknown as m.SandboxLaunch;
}

export function decodeSandboxAgent(body: unknown): m.SandboxAgent {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "SandboxAgent"),
    "name": need(d, "name", "SandboxAgent"),
    "commands": "commands" in d ? d["commands"] : [],
    "sandboxed": "sandboxed" in d ? d["sandboxed"] : false,
    "launcher": "launcher" in d ? d["launcher"] : false,
    "protection": "protection" in d ? d["protection"] : "hooks",
    "protection_note": "protection_note" in d ? d["protection_note"] : "",
  } as unknown as m.SandboxAgent;
}

export function decodeSandboxApp(body: unknown): m.SandboxApp {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "SandboxApp"),
    "name": need(d, "name", "SandboxApp"),
    "installed": "installed" in d ? d["installed"] : false,
    "note": "note" in d ? d["note"] : "",
  } as unknown as m.SandboxApp;
}

export function decodeSandboxStatus(body: unknown): m.SandboxStatus {
  const d = fields(body);
  return {
    ...d,
    "unavailable": "unavailable" in d ? d["unavailable"] : "",
    "layers": "layers" in d ? nested(d["layers"], decodeSandboxLayer) : [],
    "profile": "profile" in d ? d["profile"] : "",
    "on_path": "on_path" in d ? d["on_path"] : false,
    "restart_note": "restart_note" in d ? d["restart_note"] : "",
    "agents": "agents" in d ? nested(d["agents"], decodeSandboxAgent) : [],
    "coverage": "coverage" in d ? nested(d["coverage"], decodeSandboxLaunch) : [],
    "apps": "apps" in d ? nested(d["apps"], decodeSandboxApp) : [],
  } as unknown as m.SandboxStatus;
}

export function decodeProtectRequest(body: unknown): m.ProtectRequest {
  const d = fields(body);
  return {
    ...d,
    "path": need(d, "path", "ProtectRequest"),
  } as unknown as m.ProtectRequest;
}

export function decodeOpenInSandbox(body: unknown): m.OpenInSandbox {
  const d = fields(body);
  return {
    ...d,
    "app": need(d, "app", "OpenInSandbox"),
  } as unknown as m.OpenInSandbox;
}

export function decodeSandboxOpened(body: unknown): m.SandboxOpened {
  const d = fields(body);
  return {
    ...d,
    "message": "message" in d ? d["message"] : "",
  } as unknown as m.SandboxOpened;
}

export function decodeAskHeldBack(body: unknown): m.AskHeldBack {
  const d = fields(body);
  return {
    ...d,
    "agent": "agent" in d ? d["agent"] : "",
    "instance": "instance" in d ? d["instance"] : "",
    "capability": "capability" in d ? d["capability"] : "",
    "asked": "asked" in d ? d["asked"] : 0,
    "until": "until" in d ? d["until"] : 0.0,
    "text": "text" in d ? d["text"] : "",
  } as unknown as m.AskHeldBack;
}

export function decodeCataloguePermission(body: unknown): m.CataloguePermission {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "CataloguePermission"),
    "name": need(d, "name", "CataloguePermission"),
    "unlocks": "unlocks" in d ? d["unlocks"] : "",
    "when_blocked": "when_blocked" in d ? d["when_blocked"] : "",
    "cost": "cost" in d ? d["cost"] : "",
    "default": "default" in d ? d["default"] : "block",
    "modes": "modes" in d ? d["modes"] : [],
    "mode": "mode" in d ? d["mode"] : "block",
    "set_here": "set_here" in d ? d["set_here"] : false,
    "applies": "applies" in d ? d["applies"] : "now",
    "applies_line": "applies_line" in d ? d["applies_line"] : "",
    "controllable": "controllable" in d ? d["controllable"] : true,
    "note": "note" in d ? d["note"] : "",
  } as unknown as m.CataloguePermission;
}

export function decodePermissionRule(body: unknown): m.PermissionRule {
  const d = fields(body);
  return {
    ...d,
    "permission": need(d, "permission", "PermissionRule"),
    "mode": need(d, "mode", "PermissionRule"),
    "agent": "agent" in d ? d["agent"] : "",
    "project": "project" in d ? d["project"] : "",
    "project_shown": "project_shown" in d ? d["project_shown"] : "",
    "target": "target" in d ? d["target"] : "",
    "ports": "ports" in d ? d["ports"] : [],
  } as unknown as m.PermissionRule;
}

export function decodeFolderRule(body: unknown): m.FolderRule {
  const d = fields(body);
  return {
    ...d,
    "path": need(d, "path", "FolderRule"),
    "access": need(d, "access", "FolderRule"),
    "agent": "agent" in d ? d["agent"] : "",
    "project": "project" in d ? d["project"] : "",
    "path_shown": "path_shown" in d ? d["path_shown"] : "",
    "project_shown": "project_shown" in d ? d["project_shown"] : "",
  } as unknown as m.FolderRule;
}

export function decodeUnreadRule(body: unknown): m.UnreadRule {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "UnreadRule"),
    "list": need(d, "list", "UnreadRule"),
    "text": "text" in d ? d["text"] : "",
    "why": "why" in d ? d["why"] : "",
  } as unknown as m.UnreadRule;
}

export function decodeOpenPlace(body: unknown): m.OpenPlace {
  const d = fields(body);
  return {
    ...d,
    "path": need(d, "path", "OpenPlace"),
    "path_shown": "path_shown" in d ? d["path_shown"] : "",
    "refused": "refused" in d ? d["refused"] : false,
  } as unknown as m.OpenPlace;
}

export function decodeRestartNeeded(body: unknown): m.RestartNeeded {
  const d = fields(body);
  return {
    ...d,
    "instance": need(d, "instance", "RestartNeeded"),
    "agent": "agent" in d ? d["agent"] : "",
    "name": "name" in d ? d["name"] : "",
    "note": "note" in d ? d["note"] : "",
  } as unknown as m.RestartNeeded;
}

export function decodeNamedRule(body: unknown): m.NamedRule {
  const d = fields(body);
  return {
    ...d,
    "name": need(d, "name", "NamedRule"),
    "why": "why" in d ? d["why"] : "",
    "permission": "permission" in d ? d["permission"] : "",
  } as unknown as m.NamedRule;
}

export function decodeScopeAgent(body: unknown): m.ScopeAgent {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "ScopeAgent"),
    "name": "name" in d ? d["name"] : "",
    "sandboxed": "sandboxed" in d ? d["sandboxed"] : false,
  } as unknown as m.ScopeAgent;
}

export function decodePermissionCatalogue(body: unknown): m.PermissionCatalogue {
  const d = fields(body);
  return {
    ...d,
    "scope_agent": "scope_agent" in d ? d["scope_agent"] : "",
    "scope_project": "scope_project" in d ? d["scope_project"] : "",
    "scope_words": "scope_words" in d ? d["scope_words"] : "",
    "sandbox_unavailable": "sandbox_unavailable" in d ? d["sandbox_unavailable"] : "",
    "loosening_note": "loosening_note" in d ? d["loosening_note"] : "",
    "permissions": "permissions" in d ? nested(d["permissions"], decodeCataloguePermission) : [],
    "rules": "rules" in d ? nested(d["rules"], decodePermissionRule) : [],
    "folders": "folders" in d ? nested(d["folders"], decodeFolderRule) : [],
    "unread": "unread" in d ? nested(d["unread"], decodeUnreadRule) : [],
    "open_places": "open_places" in d ? nested(d["open_places"], decodeOpenPlace) : [],
    "not_closed": "not_closed" in d ? nested(d["not_closed"], decodeOpenPlace) : [],
    "restart_needed": "restart_needed" in d ? nested(d["restart_needed"], decodeRestartNeeded) : [],
    "always_on": "always_on" in d ? nested(d["always_on"], decodeNamedRule) : [],
    "always_blocked": "always_blocked" in d ? nested(d["always_blocked"], decodeNamedRule) : [],
    "never": "never" in d ? nested(d["never"], decodeNamedRule) : [],
    "not_controllable": "not_controllable" in d ? nested(d["not_controllable"], decodeNamedRule) : [],
    "scope_agents": "scope_agents" in d ? nested(d["scope_agents"], decodeScopeAgent) : [],
  } as unknown as m.PermissionCatalogue;
}

export function decodePermissionClear(body: unknown): m.PermissionClear {
  const d = fields(body);
  return {
    ...d,
    "permission": "permission" in d ? d["permission"] : "",
    "agent": "agent" in d ? d["agent"] : "",
    "project": "project" in d ? d["project"] : "",
    "target": "target" in d ? d["target"] : "",
    "row": "row" in d ? d["row"] : "",
  } as unknown as m.PermissionClear;
}

export function decodeFolderClear(body: unknown): m.FolderClear {
  const d = fields(body);
  return {
    ...d,
    "path": "path" in d ? d["path"] : "",
    "agent": "agent" in d ? d["agent"] : "",
    "project": "project" in d ? d["project"] : "",
    "row": "row" in d ? d["row"] : "",
  } as unknown as m.FolderClear;
}

export function decodeOpenPlaceChange(body: unknown): m.OpenPlaceChange {
  const d = fields(body);
  return {
    ...d,
    "path": "path" in d ? d["path"] : "",
    "row": "row" in d ? d["row"] : "",
  } as unknown as m.OpenPlaceChange;
}

export function decodeAgentStop(body: unknown): m.AgentStop {
  const d = fields(body);
  return {
    ...d,
    "instance": need(d, "instance", "AgentStop"),
  } as unknown as m.AgentStop;
}

export function decodeDiskUse(body: unknown): m.DiskUse {
  const d = fields(body);
  return {
    ...d,
    "mount": need(d, "mount", "DiskUse"),
    "percent": "percent" in d ? d["percent"] : 0.0,
  } as unknown as m.DiskUse;
}

export function decodeSystemStatus(body: unknown): m.SystemStatus {
  const d = fields(body);
  return {
    ...d,
    "taken_at": "taken_at" in d ? d["taken_at"] : 0.0,
    "cpu_percent": "cpu_percent" in d ? d["cpu_percent"] : 0.0,
    "memory_percent": "memory_percent" in d ? d["memory_percent"] : 0.0,
    "disks": "disks" in d ? nested(d["disks"], decodeDiskUse) : [],
    "uptime_seconds": "uptime_seconds" in d ? d["uptime_seconds"] : 0.0,
  } as unknown as m.SystemStatus;
}

export function decodeAppConnection(body: unknown): m.AppConnection {
  const d = fields(body);
  return {
    ...d,
    "remote_ip": need(d, "remote_ip", "AppConnection"),
    "remote_port": "remote_port" in d ? d["remote_port"] : 0,
    "direction": "direction" in d ? d["direction"] : "out",
    "local": "local" in d ? d["local"] : false,
    "threat": "threat" in d ? d["threat"] : "",
  } as unknown as m.AppConnection;
}

export function decodeAppTraffic(body: unknown): m.AppTraffic {
  const d = fields(body);
  return {
    ...d,
    "name": need(d, "name", "AppTraffic"),
    "agent": "agent" in d ? d["agent"] : "",
    "connections": "connections" in d ? nested(d["connections"], decodeAppConnection) : [],
  } as unknown as m.AppTraffic;
}

export function decodeNetworkTraffic(body: unknown): m.NetworkTraffic {
  const d = fields(body);
  return {
    ...d,
    "taken_at": "taken_at" in d ? d["taken_at"] : 0.0,
    "available": "available" in d ? d["available"] : true,
    "reason": "reason" in d ? d["reason"] : "",
    "rate_in": "rate_in" in d ? d["rate_in"] : 0,
    "rate_out": "rate_out" in d ? d["rate_out"] : 0,
    "local_rate_in": "local_rate_in" in d ? d["local_rate_in"] : 0,
    "local_rate_out": "local_rate_out" in d ? d["local_rate_out"] : 0,
    "apps": "apps" in d ? nested(d["apps"], decodeAppTraffic) : [],
  } as unknown as m.NetworkTraffic;
}

export function decodePublicList(body: unknown): m.PublicList {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "PublicList"),
    "name": "name" in d ? d["name"] : "",
    "names": "names" in d ? d["names"] : 0,
    "problem": "problem" in d ? d["problem"] : "",
    "refused": "refused" in d ? d["refused"] : false,
    "copy_date": "copy_date" in d ? d["copy_date"] : "",
  } as unknown as m.PublicList;
}

export function decodeBruteForce(body: unknown): m.BruteForce {
  const d = fields(body);
  return {
    ...d,
    "enabled": "enabled" in d ? d["enabled"] : false,
    "failures": "failures" in d ? d["failures"] : 0,
    "window_minutes": "window_minutes" in d ? d["window_minutes"] : 0,
    "block_minutes": "block_minutes" in d ? d["block_minutes"] : 0,
  } as unknown as m.BruteForce;
}

export function decodeAutoBlock(body: unknown): m.AutoBlock {
  const d = fields(body);
  return {
    ...d,
    "in_force": "in_force" in d ? d["in_force"] : false,
    "because": "because" in d ? d["because"] : "",
  } as unknown as m.AutoBlock;
}

export function decodeBlockedAddress(body: unknown): m.BlockedAddress {
  const d = fields(body);
  return {
    ...d,
    "ip": need(d, "ip", "BlockedAddress"),
    "reason": "reason" in d ? d["reason"] : "",
    "until": "until" in d ? d["until"] : 0.0,
  } as unknown as m.BlockedAddress;
}

export function decodeFailedLogin(body: unknown): m.FailedLogin {
  const d = fields(body);
  return {
    ...d,
    "ip": need(d, "ip", "FailedLogin"),
    "count": "count" in d ? d["count"] : 0,
    "users": "users" in d ? d["users"] : [],
    "last": "last" in d ? d["last"] : 0.0,
  } as unknown as m.FailedLogin;
}

export function decodeRemoteAccess(body: unknown): m.RemoteAccess {
  const d = fields(body);
  return {
    ...d,
    "watching": "watching" in d ? d["watching"] : false,
    "lock": "lock" in d ? d["lock"] : false,
    "brute_force": "brute_force" in d ? nested(d["brute_force"], decodeBruteForce) : decodeBruteForce({}),
    "auto_block": "auto_block" in d ? nested(d["auto_block"], decodeAutoBlock) : decodeAutoBlock({}),
    "blocked": "blocked" in d ? nested(d["blocked"], decodeBlockedAddress) : [],
    "failed_logins": "failed_logins" in d ? nested(d["failed_logins"], decodeFailedLogin) : [],
  } as unknown as m.RemoteAccess;
}

export function decodeRemoteLock(body: unknown): m.RemoteLock {
  const d = fields(body);
  return {
    ...d,
    "lock": "lock" in d ? d["lock"] : false,
    "brute_force": "brute_force" in d ? nested(d["brute_force"], decodeBruteForce) : decodeBruteForce({}),
    "blocked": "blocked" in d ? nested(d["blocked"], decodeBlockedAddress) : [],
  } as unknown as m.RemoteLock;
}

export function decodeSshSettingsChange(body: unknown): m.SshSettingsChange {
  const d = fields(body);
  return {
    ...d,
    "level": "level" in d ? d["level"] : null,
    "remove_unreadable": "remove_unreadable" in d ? d["remove_unreadable"] : [],
  } as unknown as m.SshSettingsChange;
}

export function decodeSshKeyApproval(body: unknown): m.SshKeyApproval {
  const d = fields(body);
  return {
    ...d,
    "fingerprint": need(d, "fingerprint", "SshKeyApproval"),
    "users": "users" in d ? d["users"] : [],
  } as unknown as m.SshKeyApproval;
}

export function decodeSshKeyChoice(body: unknown): m.SshKeyChoice {
  const d = fields(body);
  return {
    ...d,
    "fingerprint": need(d, "fingerprint", "SshKeyChoice"),
  } as unknown as m.SshKeyChoice;
}

export function decodeSshKeyRemoval(body: unknown): m.SshKeyRemoval {
  const d = fields(body);
  return {
    ...d,
    "user": need(d, "user", "SshKeyRemoval"),
    "fingerprint": need(d, "fingerprint", "SshKeyRemoval"),
  } as unknown as m.SshKeyRemoval;
}

export function decodeSshKeyRemovalRequested(body: unknown): m.SshKeyRemovalRequested {
  const d = fields(body);
  return {
    ...d,
    "requested": "requested" in d ? d["requested"] : true,
  } as unknown as m.SshKeyRemovalRequested;
}

export function decodeListSizeAcceptance(body: unknown): m.ListSizeAcceptance {
  const d = fields(body);
  return {
    ...d,
    "list": need(d, "list", "ListSizeAcceptance"),
  } as unknown as m.ListSizeAcceptance;
}

export function decodeRemoteSettingsChange(body: unknown): m.RemoteSettingsChange {
  const d = fields(body);
  return {
    ...d,
    "lock": "lock" in d ? d["lock"] : null,
    "brute_force_enabled": "brute_force_enabled" in d ? d["brute_force_enabled"] : null,
  } as unknown as m.RemoteSettingsChange;
}

export function decodeAddressUnblock(body: unknown): m.AddressUnblock {
  const d = fields(body);
  return {
    ...d,
    "ip": need(d, "ip", "AddressUnblock"),
  } as unknown as m.AddressUnblock;
}

export function decodeFreeze(body: unknown): m.Freeze {
  const d = fields(body);
  return {
    ...d,
    "reason": "reason" in d ? d["reason"] : "",
    "auto_release_seconds": "auto_release_seconds" in d ? d["auto_release_seconds"] : 0,
  } as unknown as m.Freeze;
}

export function decodeUnfreeze(body: unknown): m.Unfreeze {
  const d = fields(body);
  return {
    ...d,
    "by": "by" in d ? d["by"] : "local",
    "release_code": "release_code" in d ? d["release_code"] : "",
    "signature_hex": "signature_hex" in d ? d["signature_hex"] : "",
    "command_id": "command_id" in d ? d["command_id"] : "",
    "expires_at": "expires_at" in d ? d["expires_at"] : 0,
    "machine_id": "machine_id" in d ? d["machine_id"] : "",
  } as unknown as m.Unfreeze;
}

export function decodeShieldSettingOption(body: unknown): m.ShieldSettingOption {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "ShieldSettingOption"),
    "name": "name" in d ? d["name"] : "",
    "status": "status" in d ? d["status"] : "",
    "logo": "logo" in d ? d["logo"] : "",
    "note": "note" in d ? d["note"] : "",
  } as unknown as m.ShieldSettingOption;
}

export function decodeShieldSettingField(body: unknown): m.ShieldSettingField {
  const d = fields(body);
  return {
    ...d,
    "key": need(d, "key", "ShieldSettingField"),
    "kind": need(d, "kind", "ShieldSettingField"),
    "label": "label" in d ? d["label"] : "",
    "help": "help" in d ? d["help"] : "",
    "options": "options" in d ? nested(d["options"], decodeShieldSettingOption) : [],
    "pattern": "pattern" in d ? d["pattern"] : "",
    "guards_key_places": "guards_key_places" in d ? d["guards_key_places"] : false,
  } as unknown as m.ShieldSettingField;
}

export function decodeShieldSettingValues(body: unknown): m.ShieldSettingValues {
  const d = fields(body);
  return {
    ...d,
    "key": need(d, "key", "ShieldSettingValues"),
    "values": "values" in d ? d["values"] : [],
  } as unknown as m.ShieldSettingValues;
}

export function decodeShieldSettingUnread(body: unknown): m.ShieldSettingUnread {
  const d = fields(body);
  return {
    ...d,
    "option": need(d, "option", "ShieldSettingUnread"),
    "text": "text" in d ? d["text"] : "",
    "shown": "shown" in d ? d["shown"] : "",
    "why": "why" in d ? d["why"] : "",
  } as unknown as m.ShieldSettingUnread;
}

export function decodeShieldSettingsForm(body: unknown): m.ShieldSettingsForm {
  const d = fields(body);
  return {
    ...d,
    "id": need(d, "id", "ShieldSettingsForm"),
    "enabled": "enabled" in d ? d["enabled"] : false,
    "fields": "fields" in d ? nested(d["fields"], decodeShieldSettingField) : [],
    "values": "values" in d ? nested(d["values"], decodeShieldSettingValues) : [],
    "problems": "problems" in d ? d["problems"] : [],
    "unreadable": "unreadable" in d ? nested(d["unreadable"], decodeShieldSettingUnread) : [],
  } as unknown as m.ShieldSettingsForm;
}

export function decodeShieldSettingsChange(body: unknown): m.ShieldSettingsChange {
  const d = fields(body);
  return {
    ...d,
    "enabled": "enabled" in d ? d["enabled"] : null,
    "values": "values" in d ? nested(d["values"], decodeShieldSettingValues) : [],
    "remove_unreadable": "remove_unreadable" in d ? nested(d["remove_unreadable"], decodeShieldSettingValues) : [],
  } as unknown as m.ShieldSettingsChange;
}

/** Each record's decoder, by the record's name (a route's `response`). */
export const DECODERS: Record<string, (body: unknown) => unknown> = {
  Health: decodeHealth,
  Finding: decodeFinding,
  Verdict: decodeVerdict,
  CheckRequest: decodeCheckRequest,
  AskChoice: decodeAskChoice,
  Ask: decodeAsk,
  AskRequest: decodeAskRequest,
  AskAnswer: decodeAskAnswer,
  Approval: decodeApproval,
  ApprovalAnswer: decodeApprovalAnswer,
  ApprovalChallenge: decodeApprovalChallenge,
  Permission: decodePermission,
  PermissionChange: decodePermissionChange,
  ShieldRow: decodeShieldRow,
  ShieldSection: decodeShieldSection,
  ShieldOption: decodeShieldOption,
  ShieldStatus: decodeShieldStatus,
  SshKey: decodeSshKey,
  SshLogin: decodeSshLogin,
  SshUnreadable: decodeSshUnreadable,
  SshNote: decodeSshNote,
  SshControl: decodeSshControl,
  SshOrganisation: decodeSshOrganisation,
  FreezeStatus: decodeFreezeStatus,
  SshAccessStatus: decodeSshAccessStatus,
  ProtectionState: decodeProtectionState,
  ProtectionChange: decodeProtectionChange,
  ListingAccepted: decodeListingAccepted,
  ThreatStatus: decodeThreatStatus,
  ThreatMatch: decodeThreatMatch,
  NotificationPolicy: decodeNotificationPolicy,
  Settings: decodeSettings,
  SettingsChange: decodeSettingsChange,
  Event: decodeEvent,
  Job: decodeJob,
  HookAnswer: decodeHookAnswer,
  ErrorBody: decodeErrorBody,
  Agent: decodeAgent,
  AgentProtection: decodeAgentProtection,
  AgentAction: decodeAgentAction,
  AgentInstance: decodeAgentInstance,
  AgentCoverage: decodeAgentCoverage,
  AgentProblem: decodeAgentProblem,
  AgentProfile: decodeAgentProfile,
  AgentProcess: decodeAgentProcess,
  AgentFacet: decodeAgentFacet,
  AgentHistoryFacets: decodeAgentHistoryFacets,
  AgentInstructionFile: decodeAgentInstructionFile,
  AgentScopeSettings: decodeAgentScopeSettings,
  AgentMcpServer: decodeAgentMcpServer,
  AgentProfileDetail: decodeAgentProfileDetail,
  AttachedAgent: decodeAttachedAgent,
  AgentAttachCoverage: decodeAgentAttachCoverage,
  AgentProtectAll: decodeAgentProtectAll,
  ConnectedAgent: decodeConnectedAgent,
  AgentUnprotectedRun: decodeAgentUnprotectedRun,
  ConversationTurn: decodeConversationTurn,
  FindingConversation: decodeFindingConversation,
  KeptPrompt: decodeKeptPrompt,
  WatchSuggestion: decodeWatchSuggestion,
  ThreatRule: decodeThreatRule,
  ShieldEventFact: decodeShieldEventFact,
  ShieldEventStep: decodeShieldEventStep,
  ShieldEventSession: decodeShieldEventSession,
  ShieldEvent: decodeShieldEvent,
  ProtectedItem: decodeProtectedItem,
  FileRefusal: decodeFileRefusal,
  FileChange: decodeFileChange,
  SandboxLayer: decodeSandboxLayer,
  SandboxLaunch: decodeSandboxLaunch,
  SandboxAgent: decodeSandboxAgent,
  SandboxApp: decodeSandboxApp,
  SandboxStatus: decodeSandboxStatus,
  ProtectRequest: decodeProtectRequest,
  OpenInSandbox: decodeOpenInSandbox,
  SandboxOpened: decodeSandboxOpened,
  AskHeldBack: decodeAskHeldBack,
  CataloguePermission: decodeCataloguePermission,
  PermissionRule: decodePermissionRule,
  FolderRule: decodeFolderRule,
  UnreadRule: decodeUnreadRule,
  OpenPlace: decodeOpenPlace,
  RestartNeeded: decodeRestartNeeded,
  NamedRule: decodeNamedRule,
  ScopeAgent: decodeScopeAgent,
  PermissionCatalogue: decodePermissionCatalogue,
  PermissionClear: decodePermissionClear,
  FolderClear: decodeFolderClear,
  OpenPlaceChange: decodeOpenPlaceChange,
  AgentStop: decodeAgentStop,
  DiskUse: decodeDiskUse,
  SystemStatus: decodeSystemStatus,
  AppConnection: decodeAppConnection,
  AppTraffic: decodeAppTraffic,
  NetworkTraffic: decodeNetworkTraffic,
  PublicList: decodePublicList,
  BruteForce: decodeBruteForce,
  AutoBlock: decodeAutoBlock,
  BlockedAddress: decodeBlockedAddress,
  FailedLogin: decodeFailedLogin,
  RemoteAccess: decodeRemoteAccess,
  RemoteLock: decodeRemoteLock,
  SshSettingsChange: decodeSshSettingsChange,
  SshKeyApproval: decodeSshKeyApproval,
  SshKeyChoice: decodeSshKeyChoice,
  SshKeyRemoval: decodeSshKeyRemoval,
  SshKeyRemovalRequested: decodeSshKeyRemovalRequested,
  ListSizeAcceptance: decodeListSizeAcceptance,
  RemoteSettingsChange: decodeRemoteSettingsChange,
  AddressUnblock: decodeAddressUnblock,
  Freeze: decodeFreeze,
  Unfreeze: decodeUnfreeze,
  ShieldSettingOption: decodeShieldSettingOption,
  ShieldSettingField: decodeShieldSettingField,
  ShieldSettingValues: decodeShieldSettingValues,
  ShieldSettingUnread: decodeShieldSettingUnread,
  ShieldSettingsForm: decodeShieldSettingsForm,
  ShieldSettingsChange: decodeShieldSettingsChange,
};
