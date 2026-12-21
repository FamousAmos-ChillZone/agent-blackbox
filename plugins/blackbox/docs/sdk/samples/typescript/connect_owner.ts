import { connect } from "@umanitek/blackbox-sdk";

const bb = await connect();
console.log("scope:", bb.scope);
console.log("protection:", (await bb.health()).state);
