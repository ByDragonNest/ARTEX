import {
  createRequests,
  isRequestAction,
  type RequestAction,
  type Requests,
  requestReducer,
} from "@/lib/reducers/request";
import { setSlice } from "@/lib/reducers/slice";

export type ConcurrencySettingsForm = {
  enabled: boolean;
  /** Raw input value; parsed and clamped on save. */
  limit: string;
};

export type ConcurrencySettingsRequest = "load" | "save";

export type ConcurrencySettingsDialogState = {
  open: boolean;
  form: ConcurrencySettingsForm;
  /** The form holds what the server sent since the dialog opened; Save needs it. */
  loaded: boolean;
  requests: Requests<ConcurrencySettingsRequest>;
};

export type ConcurrencySettingsDialogAction =
  | RequestAction<ConcurrencySettingsRequest>
  | { type: "openChanged"; open: boolean }
  | { type: "formChanged"; patch: Partial<ConcurrencySettingsForm> }
  | { type: "settingsLoaded"; form: ConcurrencySettingsForm };

export const initialConcurrencySettingsDialogState: ConcurrencySettingsDialogState = {
  open: false,
  form: { enabled: false, limit: "5" },
  loaded: false,
  requests: createRequests(["load", "save"]),
};

export function concurrencySettingsDialogReducer(
  state: ConcurrencySettingsDialogState,
  action: ConcurrencySettingsDialogAction,
): ConcurrencySettingsDialogState {
  if (isRequestAction<ConcurrencySettingsRequest>(action)) {
    return setSlice(state, "requests", requestReducer(state.requests, action));
  }
  switch (action.type) {
    case "openChanged":
      if (action.open === state.open) return state;
      return { ...state, open: action.open, loaded: false };
    case "formChanged":
      return { ...state, form: { ...state.form, ...action.patch } };
    case "settingsLoaded":
      return { ...state, form: action.form, loaded: true };
  }
}
