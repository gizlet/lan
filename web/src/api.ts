/** One device online in this LAN, as `gizlet-lan host` reports it. */
export interface PeerInfo {
  user_id?: string;
  handle: string;
  hostname: string;
  ipv4: string;
  client: string;
  role: string;
  lan_key?: string;
  /** `"lan" | "ipv6" | "p2p"` (public IPv4) */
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
  stun_addrs?: string[];
}

export interface PublicAddressFamilies {
  ipv4: boolean;
  ipv6: boolean;
}

/** One active member's reported UDP endpoint read from gizlet.io for hole-punching. */
export interface DiscoveredPeer {
  user_id: string;
  handle?: string;
  name: string;
  client: string;
  endpoint_id: string;
  direct_addrs: string[];
  seen_at: string;
  connected: boolean;
  public_families?: PublicAddressFamilies;
  diagnostic_code?: "address_family_mismatch" | string;
}

/** `GET /api/status` and every `/ws` message. */
export interface HostStatus {
  version: string;
  state: "running" | "ended";
  ended?: "taken_over" | "gateway_deleted" | "unauthorized" | string;
  gateway_id: string;
  gateway_name: string;
  hostname: string;
  net: number;
  subnet: string;
  ipv4: string;
  udp_port: number;
  status_port: number;
  endpoint_id: string;
  mtu: number;
  max_devices: number;
  rev: number;
  shared: boolean;
  tx_bps: number;
  rx_bps: number;
  broadcast_pps: number;
  reachability: DirectReachability;
  peers: PeerInfo[];
  discovered_peers?: DiscoveredPeer[];
}

export async function fetchStatus(): Promise<HostStatus> {
  const res = await fetch("/api/status", { cache: "no-store" });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return (await res.json()) as HostStatus;
}

/**
 * Streams status updates over `/ws`, reconnecting after drops. Calls `onDown` while the host
 * cannot be reached. Returns a function that stops streaming.
 */
export function streamStatus(onStatus: (s: HostStatus) => void, onDown: (down: boolean) => void): () => void {
  let ws: WebSocket | null = null;
  let closed = false;
  let timer: number | undefined;
  let failures = 0;
  const connect = () => {
    if (closed) return;
    ws = new WebSocket(`ws://${location.host}/ws`);
    ws.onopen = () => {
      failures = 0;
      onDown(false);
    };
    ws.onmessage = (ev) => {
      try {
        onStatus(JSON.parse(ev.data) as HostStatus);
      } catch {
        // ignore a malformed frame
      }
    };
    ws.onclose = () => {
      if (closed) return;
      failures += 1;
      if (failures >= 2) onDown(true);
      timer = window.setTimeout(connect, Math.min(5000, 1000 * failures));
    };
  };
  connect();
  return () => {
    closed = true;
    if (timer) clearTimeout(timer);
    ws?.close();
  };
}
