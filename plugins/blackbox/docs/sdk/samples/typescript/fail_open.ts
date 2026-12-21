import { connect, EngineUnavailable, type AgentClient } from "@umanitek/blackbox-sdk";

let bb: AgentClient | null = null;
try {
  bb = await connect({ asAgent: true });
} catch (error) {
  if (!(error instanceof EngineUnavailable)) throw error;
  console.log("Blackbox is not available:", error.code);
}

if (bb === null) {
  console.log("Carrying on without a check.");
} else {
  const verdict = await bb.check("bash", { command: "ls" });
  console.log("decision:", verdict.decision);
}
