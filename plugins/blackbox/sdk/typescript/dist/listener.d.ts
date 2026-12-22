/**
 * Whether what listens on the engine's port is the engine (DEC-176's proof, for an agent connection: it holds no key,
 * so it can not ask for the signed nonce an owner connection checks). Node only.
 *
 *   proveListener(9700, home)   // -> "proven" | "not-ours" | "could-not-tell" | "unchecked"
 *
 * "proven": the one process listening on the port is the one the engine recorded in its home (`engine.json`: its pid),
 * and it started no later than the record was written (a reused pid never passes). "not-ours": another process holds
 * the port. "could-not-tell": no record, no listener found, two owners, another user's listener. "unchecked": this OS has
 * no lookup (macOS, Windows: the hook runner does not check there either, and says so). The OS code is in `platform/`.
 */
export type ListenerProof = "proven" | "not-ours" | "could-not-tell" | "unchecked";
export declare function proveListener(port: number, home?: string | null, platform?: string, env?: NodeJS.ProcessEnv, root?: string): ListenerProof;
