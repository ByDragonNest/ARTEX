import type { ReadStatus } from "@/lib/read-status";
import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type {
  Activity,
  Agent,
  ConvTokenSummary,
  Finding,
  LLMProfile,
  MCPServer,
  Settings,
  SkillItem,
  Stats,
  Task,
  TokenTotal,
  Tool,
  TrafficExchange,
  UsageStats,
} from "@/lib/types";

export type TokenVersion = "old" | "new";
/** "all" = every profile; a number (or null for the default bucket) = one profile. */
export type TokenTab = number | null | "all";
export type TokenDays = 7 | 30 | 90 | 180 | 365;

/** Fast-poll sources (every 5s), fetched together and applied in one dispatch. */
export type DashboardLive = {
  findings: Finding[];
  stats: Stats | null;
  settings: Settings | null;
  activity: Activity[];
  tokens: TokenTotal | null;
  convTokens: ConvTokenSummary[];
};

/** Slow-poll sources (every 15s): traffic, assets and mostly static system config. */
export type DashboardSystem = {
  traffic: TrafficExchange[];
  assetCounts: Record<string, number>;
  agents: Agent[];
  mcpServers: MCPServer[];
  skills: SkillItem[];
  tools: Tool[];
  llmProfiles: LLMProfile[];
  usageStats: UsageStats | null;
};

/** One entry per polled source; absent = it has not answered yet. */
export type DashboardSource = keyof DashboardLive | keyof DashboardSystem | "tasks";
export type DashboardReads = Partial<Record<DashboardSource, ReadStatus>>;

export type TokenView = {
  /** Data source: old = activity (task.tokens + conversations), new = the llm_usage metering ledger. */
  version: TokenVersion;
  tab: TokenTab;
  days: TokenDays;
};

export type DashboardPageState = {
  /** Polled on its own: the task list is the most expensive source. */
  tasks: Task[];
  live: DashboardLive;
  system: DashboardSystem;
  tokenView: TokenView;
  reads: DashboardReads;
};

export type DashboardPageAction =
  | { type: "tasksLoaded"; tasks: Task[] }
  // A poll carries only the sources that answered: the others keep their last data.
  | { type: "liveLoaded"; live: Partial<DashboardLive> }
  | { type: "systemLoaded"; system: Partial<DashboardSystem> }
  | { type: "readsChanged"; reads: DashboardReads }
  // Findings belong to the selected company: another company has none read yet.
  | { type: "companyChanged" }
  | { type: "tokenViewChanged"; patch: Partial<TokenView> };

export const initialDashboardPageState: DashboardPageState = {
  tasks: [],
  live: {
    findings: [],
    stats: null,
    settings: null,
    activity: [],
    tokens: null,
    convTokens: [],
  },
  system: {
    traffic: [],
    assetCounts: {},
    agents: [],
    mcpServers: [],
    skills: [],
    tools: [],
    llmProfiles: [],
    usageStats: null,
  },
  tokenView: { version: "old", tab: "all", days: 30 },
  reads: {},
};

// A poll that changes nothing keeps the same state, so it causes no render.
function mergeSlice<K extends "live" | "system" | "reads">(
  state: DashboardPageState,
  key: K,
  patch: Partial<DashboardPageState[K]>,
): DashboardPageState {
  const next = { ...state[key], ...patch };
  return JSON.stringify(next) === JSON.stringify(state[key]) ? state : { ...state, [key]: next };
}

export function dashboardPageReducer(state: DashboardPageState, action: DashboardPageAction): DashboardPageState {
  switch (action.type) {
    case "tasksLoaded":
      return action.tasks === state.tasks ? state : { ...state, tasks: action.tasks };
    case "liveLoaded":
      return mergeSlice(state, "live", action.live);
    case "systemLoaded":
      return mergeSlice(state, "system", action.system);
    case "readsChanged":
      return mergeSlice(state, "reads", action.reads);
    case "companyChanged":
      return {
        ...state,
        live: { ...state.live, findings: [] },
        reads: { ...state.reads, findings: undefined },
      };
    case "tokenViewChanged":
      return setSlice(state, "tokenView", mergePatch(state.tokenView, action.patch));
  }
}
