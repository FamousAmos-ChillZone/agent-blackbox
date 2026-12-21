/**
 * The engine's proof that it is the engine the record names, checked before the owner key is sent
 * (design §3.3): HMAC-SHA256 under the owner key of `blackbox-engine-proof/v1 \n nonce \n port \n instance`.
 * A program that took the port can not sign; one relaying to the real engine elsewhere signs another port.
 */

import crypto from "node:crypto";

export const CONTEXT = "blackbox-engine-proof/v1";

export function newNonce(): string {
  return crypto.randomBytes(24).toString("base64url");
}

export function sign(key: string, nonce: string, port: number, instanceId: string): string {
  return crypto.createHmac("sha256", key).update([CONTEXT, nonce, String(port), instanceId].join("\n")).digest("hex");
}

export function verify(key: string, nonce: string, port: number, instanceId: string, proof: unknown): boolean {
  if (typeof proof !== "string") return false;
  const expected = Buffer.from(sign(key, nonce, port, instanceId), "utf8");
  const given = Buffer.from(proof, "utf8");
  return expected.length === given.length && crypto.timingSafeEqual(expected, given);
}
