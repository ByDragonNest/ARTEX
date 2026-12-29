import { mergePatch, setSlice } from "@/lib/reducers/slice";
import type { MCPServer } from "@/lib/types";

export type Transport = "stdio" | "http" | "sse";
export type FormState = {
  name: string;
  transport: Transport;
  command: string;
  args: string;
  url: string;
  env: string;
  insecure: boolean;
  timeoutSeconds: string;
};
export const emptyForm: FormState = {
  name: "",
  transport: "stdio",
  command: "",
  args: "",
  url: "",
  env: "",
  insecure: false,
  timeoutSeconds: "",
};

export type MCPEditorTab = "config" | "tools";

export type ServerEditor = {
  open: boolean;
  /** Server being edited; null = add mode. */
  editing: MCPServer | null;
  tab: MCPEditorTab;
  form: FormState;
};

export type MCPPageState = {
  editor: ServerEditor;
};

export type MCPPageAction =
  | { type: "newServerOpened" }
  | { type: "editServerOpened"; server: MCPServer; form: FormState }
  | { type: "editorChanged"; patch: Partial<Pick<ServerEditor, "open" | "tab">> }
  | { type: "formFieldChanged"; patch: Partial<FormState> };

export const initialMCPPageState: MCPPageState = {
  editor: { open: false, editing: null, tab: "config", form: emptyForm },
};

export function mcpPageReducer(state: MCPPageState, action: MCPPageAction): MCPPageState {
  switch (action.type) {
    case "newServerOpened":
      return { ...state, editor: { open: true, editing: null, tab: "config", form: emptyForm } };
    case "editServerOpened":
      return { ...state, editor: { open: true, editing: action.server, tab: "config", form: action.form } };
    case "editorChanged":
      return setSlice(state, "editor", mergePatch<ServerEditor>(state.editor, action.patch));
    case "formFieldChanged":
      return { ...state, editor: { ...state.editor, form: { ...state.editor.form, ...action.patch } } };
  }
}

// Arguments are edited one per line, so that one holding spaces stays one. A text
// left as it was loaded gives back the stored values, whatever they contain.
export function argsToText(args: string[] | undefined): string {
  return (args ?? []).join("\n");
}

export function parseArgs(text: string, stored?: string[]): string[] {
  if (stored && text === argsToText(stored)) return stored;
  return text
    .split("\n")
    .map((line) => line.replace(/\r$/, ""))
    .filter((line) => line.trim() !== "");
}

export function envToText(env: Record<string, string> | undefined): string {
  return Object.entries(env ?? {})
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}

// What a changed argument text would not keep as it reads: stored values that are
// empty or span lines, and lines with spaces at either end.
export function argsWarnings(text: string, stored?: string[]): { lossy: boolean; padded: boolean } {
  return {
    lossy: !!stored && text !== argsToText(stored) && stored.some((a) => a.trim() === "" || /[\r\n]/.test(a)),
    padded: text.split("\n").some((line) => {
      const l = line.replace(/\r$/, "");
      return l.trim() !== "" && l !== l.trim();
    }),
  };
}

// A line without "=" is refused by number instead of being dropped. So is a name
// with spaces or ":": a header line whose token holds "=" would otherwise be
// saved as a name, which is shown unmasked.
export function parseEnv(
  text: string,
  stored?: Record<string, string>,
): { env: Record<string, string> } | { badLine: number } {
  if (stored && text === envToText(stored)) return { env: stored };
  const env: Record<string, string> = {};
  for (const [i, line] of text.split("\n").entries()) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf("=");
    const key = idx > 0 ? trimmed.slice(0, idx).trim() : "";
    if (!key || /[\s:]/.test(key)) return { badLine: i + 1 };
    env[key] = trimmed.slice(idx + 1).trim();
  }
  return { env };
}
