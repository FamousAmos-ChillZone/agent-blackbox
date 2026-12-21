/**
 * The engine's proof that it is the engine the record names, checked before the owner key is sent
 * (design §3.3): HMAC-SHA256 under the owner key of `blackbox-engine-proof/v1 \n nonce \n port \n instance`.
 * A program that took the port can not sign; one relaying to the real engine elsewhere signs another port.
 */
export declare const CONTEXT = "blackbox-engine-proof/v1";
export declare function newNonce(): string;
export declare function sign(key: string, nonce: string, port: number, instanceId: string): string;
export declare function verify(key: string, nonce: string, port: number, instanceId: string, proof: unknown): boolean;
