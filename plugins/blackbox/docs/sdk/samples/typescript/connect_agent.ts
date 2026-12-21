import { connect } from "@umanitek/blackbox-sdk";

const bb = await connect({ asAgent: true });
console.log("scope:", bb.scope);
const verdict = await bb.check("bash", { command: "ls" });
console.log("decision:", verdict.decision);
