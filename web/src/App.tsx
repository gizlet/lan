import { useEffect, useMemo, useState } from "react";
import { fetchStatus, streamStatus, type DiscoveredPeer, type HostStatus, type PeerInfo } from "./api";
import { LANGS, STRINGS, initialLang, type Lang, type Strings } from "./i18n";

function formatRate(bps: number): string {
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${Math.round(bps / 1024)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(1)} MB/s`;
}

function initialDark(): boolean {
  const q = new URLSearchParams(location.search).get("theme");
  if (q === "dark") return true;
  if (q === "light") return false;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
}

function reachLabel(s: HostStatus, t: Strings): string {
  const r = s.reachability;
  if (r.has_global_ipv6 && r.has_public_ipv4) return t.reachBoth;
  if (r.has_global_ipv6) return t.reachV6;
  if (r.has_public_ipv4) return t.reachV4;
  return t.reachLan;
}

function pathLabel(p: PeerInfo, t: Strings): { text: string; kind: string } {
  switch (p.path) {
    case "lan":
      return { text: t.pathLan, kind: "lan" };
    case "ipv6":
      return { text: t.pathV6, kind: "v6" };
    default:
      return { text: t.pathV4, kind: "v4" };
  }
}

function formatSeen(iso: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleTimeString([], { hour12: false });
}

function peerMemberLabel(p: DiscoveredPeer): string {
  if (p.handle) return `@${p.handle}`;
  return p.name || p.user_id;
}

function discoveredPeerState(dp: DiscoveredPeer, t: Strings): { text: string; kind: string } {
  if (dp.connected) return { text: t.stateConnected, kind: "lan" };
  if (dp.diagnostic_code === "address_family_mismatch") {
    return { text: t.stateFamilyMismatch, kind: "err" };
  }
  return { text: t.statePunching, kind: "punch" };
}

export function App() {
  const [lang, setLang] = useState<Lang>(() => initialLang(location.search, navigator.languages ?? [navigator.language]));
  const [status, setStatus] = useState<HostStatus | null>(null);
  const [down, setDown] = useState(false);
  const t = STRINGS[lang];

  useEffect(() => {
    document.documentElement.dataset.theme = initialDark() ? "dark" : "light";
  }, []);

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  useEffect(() => {
    fetchStatus()
      .then(setStatus)
      .catch(() => setDown(true));
    return streamStatus(setStatus, setDown);
  }, []);

  useEffect(() => {
    document.title = status ? `${status.gateway_name} · ${t.brand}` : t.brand;
  }, [status, t]);

  const peers = useMemo(
    () => (status?.peers ?? []).filter((p) => p.role !== "gateway").sort((a, b) => ipOrder(a.ipv4) - ipOrder(b.ipv4)),
    [status],
  );
  const discoveredPeers = useMemo(
    () =>
      [...(status?.discovered_peers ?? [])].sort((a, b) => {
        if (a.connected !== b.connected) return a.connected ? -1 : 1;
        return b.seen_at.localeCompare(a.seen_at);
      }),
    [status],
  );

  const running = status?.state === "running" && !down;
  const endedText = status?.state === "ended" ? (t.ended[status.ended ?? ""] ?? t.endedOther) : null;
  const hasFamilyMismatch =
    running &&
    discoveredPeers.some((dp) => !dp.connected && dp.diagnostic_code === "address_family_mismatch");
  const familyMismatchHint =
    hasFamilyMismatch && status
      ? status.reachability.has_global_ipv6 && !status.reachability.has_public_ipv4
        ? t.familyMismatchHostV6Hint(status.udp_port)
        : t.familyMismatchHostV4Hint(status.udp_port)
      : null;

  return (
    <div className="page">
      <header className="top">
        <div className="brand">
          <span className="logo" aria-hidden="true" />
          {t.brand}
        </div>
        <label className="lang">
          <span className="sr-only">{t.language}</span>
          <select value={lang} onChange={(e) => setLang(e.target.value as Lang)} aria-label={t.language}>
            {LANGS.map(([code, name]) => (
              <option key={code} value={code}>
                {name}
              </option>
            ))}
          </select>
        </label>
      </header>

      <main className="main">
        {!status ? (
          <p className="loading">{down ? t.offline : t.loading}</p>
        ) : (
          <>
            <div className="head">
              <h1>{status.gateway_name}</h1>
              <span className={`pill ${running ? "on" : "off"}`}>
                <i />
                {running ? t.hosting : t.stopped}
              </span>
            </div>

            {endedText && <p className="banner">{endedText}</p>}
            {!endedText && down && <p className="banner">{t.offline}</p>}

            <section className="grid" aria-label={status.gateway_name}>
              <Cell label={t.subnet} value={status.subnet} />
              <Cell label={t.pc} value={status.ipv4} sub={status.hostname} />
              <Cell label={t.udp} value={String(status.udp_port)} />
              <Cell
                label={t.reach}
                value={reachLabel(status, t)}
                sub={status.reachability.direct_addrs.slice(0, 3).join(" · ") || undefined}
                warn={status.reachability.lan_only}
              />
              <Cell label={t.online} value={`${peers.length} / ${status.max_devices}`} />
              <Cell label={t.sent} value={formatRate(status.tx_bps)} />
              <Cell label={t.received} value={formatRate(status.rx_bps)} />
              <Cell label={t.broadcast} value={`${status.broadcast_pps} ${t.pps}`} />
            </section>

            {status.reachability.lan_only && running && <p className="hint">{t.lanOnlyHint(status.udp_port)}</p>}
            {familyMismatchHint && (
              <p className="hint err" role="alert">
                {familyMismatchHint}
              </p>
            )}

            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>{t.device}</th>
                    <th>{t.account}</th>
                    <th>{t.virtualIp}</th>
                    <th>{t.path}</th>
                    <th>{t.latency}</th>
                    <th>{t.rate}</th>
                  </tr>
                </thead>
                <tbody>
                  <tr className="gw">
                    <td>
                      <b>{t.pc}</b>
                      <span className="muted"> · {status.hostname}</span>
                    </td>
                    <td className="muted">—</td>
                    <td className="mono">{status.ipv4}</td>
                    <td>
                      <span className="path gw">{t.gateway}</span>
                    </td>
                    <td className="mono muted">—</td>
                    <td className="mono muted">—</td>
                  </tr>
                  {peers.map((p) => {
                    const path = pathLabel(p, t);
                    return (
                      <tr key={`${p.ipv4}-${p.hostname}`}>
                        <td>
                          <b>{p.hostname}</b>
                        </td>
                        <td>{p.handle ? `@${p.handle}` : "—"}</td>
                        <td className="mono">{p.ipv4}</td>
                        <td>
                          <span className={`path ${path.kind}`}>{path.text}</span>
                        </td>
                        <td className="mono">{p.rtt_ms != null ? `${p.rtt_ms} ms` : "—"}</td>
                        <td className="mono">
                          {formatRate(p.tx_bps)} / {formatRate(p.rx_bps)}
                        </td>
                      </tr>
                    );
                  })}
                  {peers.length === 0 && (
                    <tr>
                      <td colSpan={6} className="none">
                        {t.noDevices}
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>

            <section className="section" aria-label={t.discoveredTitle}>
              <h2 className="section-title">{t.discoveredTitle}</h2>
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>{t.account}</th>
                      <th>{t.discoveredClient}</th>
                      <th>{t.discoveredEndpoints}</th>
                      <th>{t.discoveredState}</th>
                      <th>{t.discoveredSeen}</th>
                    </tr>
                  </thead>
                  <tbody>
                    {discoveredPeers.map((dp) => {
                      const st = discoveredPeerState(dp, t);
                      return (
                        <tr key={dp.endpoint_id}>
                          <td>
                            <b>{peerMemberLabel(dp)}</b>
                            {dp.handle && dp.name && dp.name !== dp.handle && (
                              <span className="muted"> · {dp.name}</span>
                            )}
                          </td>
                          <td className="mono muted">{dp.client || "—"}</td>
                          <td className="mono wrap">{dp.direct_addrs.join(" · ") || "—"}</td>
                          <td>
                            <span className={`path ${st.kind}`}>{st.text}</span>
                          </td>
                          <td className="mono muted">{formatSeen(dp.seen_at)}</td>
                        </tr>
                      );
                    })}
                    {discoveredPeers.length === 0 && (
                      <tr>
                        <td colSpan={5} className="none">
                          {t.noDiscovered}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </section>

            <p className="foot">
              {t.localOnly} · 127.0.0.1:{status.status_port} · gizlet-lan {status.version}
            </p>
          </>
        )}
      </main>
    </div>
  );
}

function ipOrder(ip: string): number {
  const last = Number(ip.split(".")[3]);
  return Number.isFinite(last) ? last : 999;
}

function Cell({ label, value, sub, warn }: { label: string; value: string; sub?: string; warn?: boolean }) {
  return (
    <div className={`cell${warn ? " warn" : ""}`}>
      <span className="label">{label}</span>
      <b>{value}</b>
      {sub && <small>{sub}</small>}
    </div>
  );
}
