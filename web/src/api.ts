export interface PeerInfo {
  user_id?: string;
  handle: string;
  hostname: string;
  ipv4: string;
  client: string;
  role: string;
  lan_key?: string;
  path?: string;
  rtt_ms?: number;
  tx_bps: number;
  rx_bps: number;
}

export interface DirectReachability {
  has_global_ipv6: boolean;
  has_public_ipv4: boolean;
  has_lan_ipv4: boolean;
  lan_only: boolean;
  udp_port?: number;
  direct_addrs: string[];
}

export interface DaemonStatus {
  version: string;
  signed_in: boolean;
  user_id?: string;
  handle?: string;
  api_base?: string;
  dashboard_port: number;
  mode: "idle" | "host" | "client";
  state: string;
  gateway_id?: string;
  gateway_name?: string;
  endpoint_id?: string;
  ipv4?: string;
  gw_ipv4?: string;
  mtu: number;
  max_devices: number;
  rev: number;
  shared: boolean;
  path?: string;
  rtt_ms?: number;
  tx_bps: number;
  rx_bps: number;
  broadcast_pps: number;
  last_error?: string;
  reachability?: DirectReachability;
  peers: PeerInfo[];
}

export interface GatewaySummary {
  id: string;
  name: string;
  owner_user_id: string;
  owner_handle: string | null;
  owner_name: string;
  role: "admin" | "member";
  status: string;
  join_code: string | null;
  accept_applies: boolean;
  max_devices: number;
  rev: number;
  shared: boolean;
  member_count: number;
  pending_count: number;
  online: boolean;
  host_seen_at: string | null;
}

export interface GatewayInvite {
  gateway_id: string;
  gateway_name: string;
  owner_handle: string | null;
  owner_name: string;
  invited_by_handle: string | null;
  online: boolean;
}

export interface GatewayApplication {
  gateway_id: string;
  gateway_name: string;
  owner_handle: string | null;
  owner_name: string;
}

export interface MyGatewaysResponse {
  gateways: GatewaySummary[];
  invites: GatewayInvite[];
  applications: GatewayApplication[];
}

export interface GatewayMember {
  user_id: string;
  handle: string | null;
  name: string;
  role: string;
  status: "pending_admin" | "pending_user" | "active" | "kicked";
  kicked_at: string | null;
}

export interface MembersResponse {
  gateway_id: string;
  rev: number;
  members: GatewayMember[];
}

async function req<T>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.ok) {
    if (res.status === 204) return undefined as T;
    return res.json() as Promise<T>;
  }
  const err = await res.json().catch(() => null);
  throw new Error(err?.error?.message || err?.message || `HTTP ${res.status}`);
}

export const api = {
  status: () => req<DaemonStatus>("GET", "/api/status"),
  gateways: () => req<MyGatewaysResponse>("GET", "/api/gateways"),
  createGateway: (name: string) => req<GatewaySummary>("POST", "/api/gateways", { name }),
  updateGateway: (id: string, patch: { name?: string; accept_applies?: boolean; reset_join_code?: boolean }) =>
    req<GatewaySummary>("PATCH", `/api/gateways/${encodeURIComponent(id)}`, patch),
  deleteGateway: (id: string) => req<void>("DELETE", `/api/gateways/${encodeURIComponent(id)}`),
  members: (id: string) => req<MembersResponse>("GET", `/api/gateways/${encodeURIComponent(id)}/members`),
  apply: (join_code: string) => req<{ gateway_id: string; gateway_name: string; status: string }>("POST", "/api/gateways/apply", { join_code }),
  invite: (id: string, handle: string) => req<unknown>("POST", `/api/gateways/${encodeURIComponent(id)}/invite`, { handle }),
  approve: (id: string, userId: string) =>
    req<unknown>("POST", `/api/gateways/${encodeURIComponent(id)}/members/${encodeURIComponent(userId)}/approve`, {}),
  removeMember: (id: string, userId: string) =>
    req<{ action: string; rev: number }>("DELETE", `/api/gateways/${encodeURIComponent(id)}/members/${encodeURIComponent(userId)}`),
  startHost: (gateway_id: string, takeover = false) =>
    req<DaemonStatus>("POST", "/api/host/start", { gateway_id, takeover }),
  stop: () => req<DaemonStatus>("POST", "/api/stop", {}),
  connectClient: (gateway_id: string) => req<DaemonStatus>("POST", "/api/client/connect", { gateway_id }),
  ping: () => req<{ rtt_ms: number }>("POST", "/api/ping", {}),
  browserUrl: () => req<{ url: string }>("POST", "/api/dashboard/launch-url", {}),
};
