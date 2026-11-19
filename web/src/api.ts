// The one way the console talks to the server.

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly details?: unknown,
  ) {
    super(message);
  }
}

/** Asked when the server wants identity confirmed; resolves to whether it was. */
let confirmIdentity: () => Promise<boolean> = async () => false;
export function onReauthRequired(handler: () => Promise<boolean>) {
  confirmIdentity = handler;
}

/** Called when the session turns out to have ended. */
let sessionEnded: () => void = () => {};
export function onSessionEnded(handler: () => void) {
  sessionEnded = handler;
}

async function send(method: string, path: string, body?: unknown): Promise<Response> {
  return fetch(path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  let response = await send(method, path, body);
  let payload = await response.json().catch(() => null);
  if (response.status === 403 && payload?.error?.code === "reauth_required" && (await confirmIdentity())) {
    response = await send(method, path, body);
    payload = await response.json().catch(() => null);
  }
  if (response.ok) return payload as T;
  const error = payload?.error;
  if (response.status === 401 && error?.code === "not_signed_in") sessionEnded();
  throw new ApiError(response.status, error?.code ?? "unknown", error?.message ?? response.statusText, error?.details);
}

export const get = <T = any>(path: string) => api<T>("GET", path);
export const post = <T = any>(path: string, body: unknown = {}) => api<T>("POST", path, body);
export const put = <T = any>(path: string, body: unknown) => api<T>("PUT", path, body);
export const patch = <T = any>(path: string, body: unknown) => api<T>("PATCH", path, body);
export const del = <T = any>(path: string) => api<T>("DELETE", path);

// ── shapes ──────────────────────────────────────────────────────────────

export type Stage = "none" | "second_factor" | "enroll" | "full";

export interface AuthState {
  stage: Stage;
  account?: { id: string; username: string; display_name: string; locale: string; timezone: string; platform_admin: boolean };
  reauth_valid_seconds?: number | null;
  /** The second factors the account can sign in with. */
  methods?: ("passkey" | "totp" | "recovery_code")[];
  /** Whether the server can do passkeys at the address it is reached at. */
  passkeys_available?: boolean;
}

export interface TreeNode {
  id: string;
  parent_id: string | null;
  placeholder: boolean;
  type?: string;
  name?: string;
  status?: string;
  environment?: string | null;
  data_classification?: string[];
  ai_policy?: string | null;
  effective_ai_policy?: string | null;
  /** `manual`, `discovered` or `imported`. */
  source?: string;
  attrs?: Record<string, unknown>;
  can?: { node_manage: boolean; grant_manage: boolean; audit_read: boolean };
}

export interface Tree {
  root: string;
  nodes: TreeNode[];
  edges: { id: string; from_node: string; to_node: string; type: string; status: string }[];
  project_owner: boolean;
}

export interface Registry {
  node_types: { key: string; source: string; icon: string | null; root: boolean; allowed_parents: string[] | null; hosts_agent: boolean }[];
  edge_types: { key: string; source: string; color: string | null }[];
  capabilities: { key: string; source: string; class: string; ai_usable: boolean }[];
  event_types: { key: string; source: string; category: string }[];
}

export interface Grant {
  id: string;
  subject: { type: string; id: string; label: string | null; username: string | null };
  node_id: string;
  node_name: string;
  capability: string;
  effect: string;
  expires_at: string | null;
  expired: boolean;
  reason: string | null;
  created_at: string;
  created_by: string | null;
  inherited?: boolean;
}

export interface Subjects {
  accounts: { id: string; username: string; display_name: string; status: string }[];
  roles: { id: string; key: string; name: string }[];
}

export interface EventRow {
  seq: number;
  at: string;
  type: string;
  actor: string | null;
  via: string;
  node_id: string | null;
  node_name: string | null;
  payload: Record<string, unknown>;
  ip: string | null;
}
