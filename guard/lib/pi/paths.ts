import { join } from "node:path";
import { getAgentDir } from "@earendil-works/pi-coding-agent";

export const AGENT_DIR = getAgentDir();
export const DATA_DIR = join(AGENT_DIR, "guard");
