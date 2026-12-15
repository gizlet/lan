import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  Copy,
  ExternalLink,
  Globe,
  Moon,
  Network,
  Plus,
  RefreshCw,
  ShieldAlert,
  Sun,
  Users,
} from "lucide-react";
import {
  api,
  type DaemonStatus,
  type GatewayMember,
  type GatewaySummary,
  type MyGatewaysResponse,
} from "./api";

type Tab = "overview" | "members" | "gateways";

function formatRate(bps: number): string {
  if (bps < 1024) return `${bps} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function initialDark(): boolean {
  const q = new URLSearchParams(location.search).get("theme");
  if (q === "dark") return true;
  if (q === "light") return false;
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ?? false;
}

function initialLang(): "zh" | "en" {
  const q = new URLSearchParams(location.search).get("lang");
  if (q?.startsWith("en")) return "en";
  if (q?.startsWith("zh")) return "zh";
  return navigator.language.toLowerCase().startsWith("zh") ? "zh" : "en";
}

export function App() {
  const [dark, setDark] = useState(initialDark);
  const [lang, setLang] = useState<"zh" | "en">(initialLang);
  const [tab, setTab] = useState<Tab>("overview");
  const [status, setStatus] = useState<DaemonStatus | null>(null);
  const [gwData, setGwData] = useState<MyGatewaysResponse>({ gateways: [], invites: [], applications: [] });
  const [selectedGwId, setSelectedGwId] = useState<string>("");
  const [members, setMembers] = useState<GatewayMember[]>([]);
  const [inviteHandle, setInviteHandle] = useState("");
  const [newGwName, setNewGwName] = useState("");
  const [joinCodeInput, setJoinCodeInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [toast, setToast] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const zh = lang === "zh";

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  const notify = useCallback((text: string, kind: "ok" | "err" = "ok") => {
    setToast({ kind, text });
  }, []);

  useEffect(() => {
    if (!toast) return;
    const id = setTimeout(() => setToast(null), 4000);
    return () => clearTimeout(id);
  }, [toast]);

  const refreshGateways = useCallback(async () => {
    try {
      const data = await api.gateways();
      setGwData(data);
    } catch {
      // Signed out or offline
    }
  }, []);

  const refreshAll = useCallback(async () => {
    try {
      const st = await api.status();
      setStatus(st);
      if (st.signed_in) {
        const data = await api.gateways();
        setGwData(data);
        setSelectedGwId((prev) => st.gateway_id || prev || data.gateways[0]?.id || "");
      }
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), "err");
    }
  }, [notify]);

  useEffect(() => {
    refreshAll();
  }, [refreshAll]);

  // Live telemetry over local /ws WebSocket with auto-reconnect.
  useEffect(() => {
    let ws: WebSocket | null = null;
    let closed = false;
    let timer: number | undefined;
    const connect = () => {
      if (closed) return;
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      ws = new WebSocket(`${proto}//${location.host}/ws`);
      ws.onmessage = (ev) => {
        try {
          const next = JSON.parse(ev.data) as DaemonStatus;
          setStatus(next);
          if (next.gateway_id) {
            setSelectedGwId((prev) => prev || next.gateway_id || "");
          }
        } catch {
          // ignore malformed frame
        }
      };
      ws.onclose = () => {
        if (!closed) timer = window.setTimeout(connect, 2000);
      };
    };
    connect();
    return () => {
      closed = true;
      if (timer) clearTimeout(timer);
      ws?.close();
    };
  }, []);

  const activeGw: GatewaySummary | undefined = useMemo(() => {
    const id = status?.gateway_id || selectedGwId;
    return gwData.gateways.find((g) => g.id === id) || gwData.gateways[0];
  }, [gwData.gateways, selectedGwId, status?.gateway_id]);

  const loadMembers = useCallback(async (gwId: string) => {
    if (!gwId) return;
    try {
      const res = await api.members(gwId);
      setMembers(res.members);
    } catch {
      setMembers([]);
    }
  }, []);

  useEffect(() => {
    if (status?.signed_in && activeGw?.role === "admin") {
      loadMembers(activeGw.id);
    } else {
      setMembers([]);
    }
  }, [activeGw?.id, activeGw?.role, loadMembers, status?.signed_in]);

  const pendingCount = useMemo(
    () => members.filter((m) => m.status === "pending_admin").length,
    [members],
  );

  async function runAction(fn: () => Promise<void>) {
    setBusy(true);
    try {
      await fn();
    } catch (e) {
      notify(e instanceof Error ? e.message : String(e), "err");
    } finally {
      setBusy(false);
    }
  }

  async function handleStartHost(gwId: string, takeover = false) {
    await runAction(async () => {
      try {
        const st = await api.startHost(gwId, takeover);
        setStatus(st);
        setSelectedGwId(gwId);
        await refreshGateways();
        notify(zh ? "Gateway 已启动" : "Gateway started");
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        if (!takeover && msg.toLowerCase().includes("conflict")) {
          if (window.confirm(zh ? "另一台设备正在运行该 Gateway，是否强制接管？" : "Another host is online for this Gateway. Take over?")) {
            const st = await api.startHost(gwId, true);
            setStatus(st);
            setSelectedGwId(gwId);
            await refreshGateways();
            notify(zh ? "已接管并启动 Gateway" : "Took over and started Gateway");
            return;
          }
        }
        throw e;
      }
    });
  }

  async function handleConnectClient(gwId: string) {
    await runAction(async () => {
      const st = await api.connectClient(gwId);
      setStatus(st);
      setSelectedGwId(gwId);
      notify(zh ? "正在直连 Gateway…" : "Connecting to Gateway…");
    });
  }

  async function handleStop() {
    await runAction(async () => {
      const st = await api.stop();
      setStatus(st);
      await refreshGateways();
      notify(zh ? "已停止虚拟局域网" : "Virtual LAN stopped");
    });
  }

  async function handleCopyCode(code: string) {
    try {
      await navigator.clipboard.writeText(code);
      notify(zh ? `已复制申请码 ${code}` : `Copied ${code}`);
    } catch {
      notify(code);
    }
  }

  async function handleOpenBrowser() {
    await runAction(async () => {
      const { url } = await api.browserUrl();
      window.open(url, "_blank", "noopener");
      try {
        await navigator.clipboard.writeText(url);
      } catch {
        // clipboard may be blocked in webviews
      }
      notify(zh ? "已生成一次性打开链接" : "Opened with one-time launch token");
    });
  }

  const reach = status?.reachability;
  const reachTitle = !reach
    ? (status?.mode === "client" ? (status.path?.toUpperCase() || "P2P") : "—")
    : reach.has_global_ipv6 && reach.has_public_ipv4
      ? "IPv6 + UPnP"
      : reach.has_global_ipv6
        ? (zh ? "公网 IPv6" : "Global IPv6")
        : reach.has_public_ipv4
          ? (zh ? "UPnP / 公网 IPv4" : "UPnP / Public IPv4")
          : (zh ? "仅限本地局域网" : "Local LAN Only");
  const reachSub = !reach
    ? (status?.mode === "client"
        ? `${zh ? "零中继直连" : "Direct QUIC"} · ${status.rtt_ms != null ? `${status.rtt_ms} ms` : "—"}`
        : (zh ? "未运行" : "Stopped"))
    : reach.lan_only
      ? (zh ? "可开启路由器 UPnP / IPv6 或配置端口转发" : "Enable router UPnP / IPv6 or port forwarding")
      : `${zh ? "零中继" : "Direct"} · UDP :${reach.udp_port ?? 51821}`;

  const isRunning = status?.mode === "host" || status?.mode === "client";

  return (
    <div className="shell">
      <aside className="sidebar">
        <div>
          <div className="brand">
            <div className="logo">GL</div>
            <div>
              <div className="brand-title">Gizlet LAN</div>
              <div className="brand-sub">{status?.ipv4 || "10.199.0.1"} · v{status?.version || "0.1"}</div>
            </div>
          </div>
          <div className="nav-lbl">Router</div>
          <button className={`nav-btn ${tab === "overview" ? "active" : ""}`} onClick={() => setTab("overview")}>
            <span className="nav-btn-left"><Activity size={14} />{zh ? "总览与在线设备" : "Overview & Peers"}</span>
            <span className="nav-count">{status?.peers.length ?? 0}</span>
          </button>
          <button className={`nav-btn ${tab === "members" ? "active" : ""}`} onClick={() => setTab("members")}>
            <span className="nav-btn-left"><Users size={14} />{zh ? "成员与审批" : "Members"}</span>
            <span className="nav-count">{pendingCount}</span>
          </button>
          <button className={`nav-btn ${tab === "gateways" ? "active" : ""}`} onClick={() => setTab("gateways")}>
            <span className="nav-btn-left"><Network size={14} />{zh ? "全部 Gateway" : "All Gateways"}</span>
            <span className="nav-count">{gwData.gateways.length}</span>
          </button>
        </div>

        <div className="sidebar-foot">
          <div style={{ display: "flex", gap: 6 }}>
            <button className="btn sm" style={{ flex: 1, justifyContent: "center" }} onClick={() => setLang(zh ? "en" : "zh")}>
              <Globe size={12} /> {zh ? "EN" : "中文"}
            </button>
            <button className="btn sm" style={{ flex: 1, justifyContent: "center" }} onClick={() => setDark(!dark)}>
              {dark ? <Sun size={12} /> : <Moon size={12} />} {dark ? (zh ? "亮色" : "Light") : (zh ? "暗色" : "Dark")}
            </button>
          </div>
          <div className="url-bar">
            <div><strong>{zh ? "本机管理（仅 127.0.0.1）" : "Local Admin Only"}</strong></div>
            <div>http://127.0.0.1:{status?.dashboard_port ?? 7780}</div>
            {status?.signed_in && (
              <div>@{status.handle || status.user_id?.slice(0, 8)} · {(status.api_base || "https://gizlet.io").replace(/^https?:\/\//, "")}</div>
            )}
          </div>
        </div>
      </aside>

      <main className="main">
        <header className="topbar">
          <div className="title-group">
            <h1 className="h-title">{status?.gateway_name || activeGw?.name || (zh ? "Gizlet 虚拟局域网" : "Gizlet Virtual LAN")}</h1>
            {status?.mode === "host" && (
              <span className="badge ok"><span className="badge-dot" />{zh ? "Gateway 运行中" : "Gateway Running"}</span>
            )}
            {status?.mode === "client" && (
              <span className={`badge ${status.state === "connected" ? "ok" : "warn"}`}>
                <span className="badge-dot" />
                {status.state === "connected" ? (zh ? "Client 已连接" : "Client Connected") : status.state}
              </span>
            )}
            {(!status || status.mode === "idle") && (
              <span className="badge"><span className="badge-dot" />{zh ? "未运行" : "Idle"}</span>
            )}
          </div>

          <div className="actions">
            {activeGw?.join_code && (
              <button className="btn" onClick={() => handleCopyCode(activeGw.join_code!)}>
                <Copy size={13} /> {activeGw.join_code}
              </button>
            )}
            <button className="btn" onClick={refreshAll} disabled={busy} title={zh ? "刷新" : "Refresh"}>
              <RefreshCw size={13} />
            </button>
            <button className="btn" onClick={handleOpenBrowser} disabled={busy}>
              <ExternalLink size={13} /> {zh ? "浏览器打开" : "Browser"}
            </button>
            {isRunning ? (
              <button className="btn primary" onClick={handleStop} disabled={busy}>
                {status?.mode === "host" ? (zh ? "停止 Gateway" : "Stop Gateway") : (zh ? "断开连接" : "Disconnect")}
              </button>
            ) : activeGw && status?.signed_in ? (
              activeGw.role === "admin" ? (
                <button className="btn primary" onClick={() => handleStartHost(activeGw.id)} disabled={busy}>
                  {zh ? "启动 Gateway" : "Start Gateway"}
                </button>
              ) : (
                <button className="btn primary" onClick={() => handleConnectClient(activeGw.id)} disabled={busy || !activeGw.online}>
                  {zh ? "作为 Client 连入" : "Connect"}
                </button>
              )
            ) : null}
          </div>
        </header>

        <div className="content">
          {toast && (
            <div className={`banner ${toast.kind === "err" ? "err" : ""}`}>
              <span>{toast.text}</span>
              <button className="btn sm" onClick={() => setToast(null)}>×</button>
            </div>
          )}

          {status && !status.signed_in ? (
            <div className="card">
              <div className="empty-state">
                <ShieldAlert size={28} />
                <h3>{zh ? "尚未登录 Gizlet 账号" : "Not signed in to Gizlet"}</h3>
                <p>
                  {zh
                    ? "请在桌面启动器的账号设置中登录 Gizlet 账号，登录态将自动经本机受权通道同步至此路由器后台（后台不落盘存令牌）。"
                    : "Sign in with your Gizlet account in the desktop Launcher. Your session will sync automatically in memory (never written to disk)."}
                </p>
                <button className="btn" onClick={refreshAll}>{zh ? "重新检测登录态" : "Check again"}</button>
              </div>
            </div>
          ) : (
            <>
              <div className="kpis">
                <div className="kpi">
                  <div className="kpi-lbl">{zh ? "虚拟网段" : "Virtual Subnet"}</div>
                  <div className="kpi-val">{status?.ipv4 || "10.199.0.1/24"}</div>
                  <div className="kpi-sub">MTU {status?.mtu ?? 1150} · {zh ? "零拆包" : "Zero-frag"}</div>
                </div>
                <div className="kpi">
                  <div className="kpi-lbl">{zh ? "在线连接" : "Online Peers"}</div>
                  <div className="kpi-val">{status?.peers.length ?? 0} / {status?.max_devices ?? 32}</div>
                  <div className="kpi-sub">{zh ? "星型路由 · 64 pps 限速" : "Star · 64 pps guard"}</div>
                </div>
                <div className="kpi">
                  <div className="kpi-lbl">{zh ? "实时吞吐 TX / RX" : "Throughput TX / RX"}</div>
                  <div className="kpi-val">{formatRate(status?.tx_bps ?? 0)} / {formatRate(status?.rx_bps ?? 0)}</div>
                  <div className="kpi-sub">{zh ? `广播转发 ${status?.broadcast_pps ?? 0} pps` : `Broadcast ${status?.broadcast_pps ?? 0} pps`}</div>
                </div>
                <div className={`kpi ${reach?.lan_only && status?.mode === "host" ? "warn" : ""}`}>
                  <div className="kpi-lbl">{zh ? "外层直连状态" : "Direct Reachability"}</div>
                  <div className="kpi-val">{reachTitle}</div>
                  <div className="kpi-sub">{reachSub}</div>
                </div>
              </div>

              {tab === "overview" && (
                <div className="card">
                  <div className="card-hd">
                    <div>
                      <div className="card-title">{zh ? "当前连入设备" : "Connected Devices"}</div>
                      <div className="card-sub">
                        {zh
                          ? "本地游戏服务器监听 0.0.0.0 即可经 10.199.0.1 被下列全部设备发现与连接"
                          : "Local game servers on 0.0.0.0 are reachable at 10.199.0.1 by all connected peers"}
                      </div>
                    </div>
                    <span className="badge">rev #{status?.rev ?? activeGw?.rev ?? 1}</span>
                  </div>
                  {status?.peers.length ? (
                    <div className="table-wrap">
                      <table className="table">
                        <thead>
                          <tr>
                            <th>{zh ? "设备 / 主机名" : "Device"}</th>
                            <th>{zh ? "用户" : "User"}</th>
                            <th>{zh ? "虚拟 IPv4" : "Virtual IPv4"}</th>
                            <th>{zh ? "链路与延迟" : "Path & RTT"}</th>
                            <th>{zh ? "速率" : "Rate"}</th>
                            <th className="right">{zh ? "操作" : "Action"}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {status.peers.map((p) => (
                            <tr key={`${p.ipv4}-${p.hostname}`}>
                              <td>
                                <strong>{p.hostname}</strong>
                                <div className="muted">{p.client}</div>
                              </td>
                              <td className="mono">{p.handle ? `@${p.handle}` : "Host"}</td>
                              <td className="mono">{p.ipv4}</td>
                              <td>
                                <span className="badge ok">
                                  {(p.path || "p2p").toUpperCase()} {p.rtt_ms != null ? `· ${p.rtt_ms}ms` : ""}
                                </span>
                              </td>
                              <td className="mono">{formatRate(p.tx_bps)} / {formatRate(p.rx_bps)}</td>
                              <td className="right">
                                {p.lan_key ? (
                                  <span className="badge ok">{zh ? "Remote Access 就绪" : "Remote Ready"}</span>
                                ) : status.mode === "host" && p.user_id && p.user_id !== status.user_id && activeGw ? (
                                  <button
                                    className="btn sm destructive"
                                    disabled={busy}
                                    onClick={() =>
                                      runAction(async () => {
                                        await api.removeMember(activeGw.id, p.user_id!);
                                        await loadMembers(activeGw.id);
                                        notify(zh ? `已踢出 @${p.handle}` : `Kicked @${p.handle}`);
                                      })
                                    }
                                  >
                                    {zh ? `踢出 @${p.handle}` : `Kick @${p.handle}`}
                                  </button>
                                ) : (
                                  <span className="muted">{p.role}</span>
                                )}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  ) : (
                    <div className="empty-state">
                      <p>
                        {isRunning
                          ? (zh ? "当前尚无其他设备连入。在掌机 设置 → 局域网（Nets）中选择此 Gateway 即可直连。" : "No peers connected yet. Select this Gateway in Gizlet OS Settings → Nets.")
                          : (zh ? "点击右上角「启动 Gateway」或在「全部 Gateway」中选择一个局域网。" : "Click Start Gateway above or select a Gateway under All Gateways.")}
                      </p>
                    </div>
                  )}
                </div>
              )}

              {tab === "members" && (
                <div className="card">
                  <div className="card-hd">
                    <div>
                      <div className="card-title">{zh ? "成员管理与双向审批" : "Members & Approvals"}</div>
                      <div className="card-sub">
                        {activeGw
                          ? `${activeGw.name} · ${activeGw.role === "admin" ? (zh ? "管理员" : "Admin") : (zh ? "普通成员" : "Member")}`
                          : (zh ? "请先创建或选择一个 Gateway" : "Select a Gateway first")}
                      </div>
                    </div>
                    {activeGw?.role === "admin" && (
                      <div className="row-acts">
                        <button
                          className="btn sm"
                          disabled={busy}
                          onClick={() =>
                            runAction(async () => {
                              await api.updateGateway(activeGw.id, { reset_join_code: true });
                              await refreshGateways();
                              notify(zh ? "申请码已重置" : "Join code reset");
                            })
                          }
                        >
                          {zh ? "重置申请码" : "Reset code"}
                        </button>
                        <button
                          className="btn sm"
                          disabled={busy}
                          onClick={() =>
                            runAction(async () => {
                              await api.updateGateway(activeGw.id, { accept_applies: !activeGw.accept_applies });
                              await refreshGateways();
                              notify(zh ? "已切换申请开关" : "Updated join code setting");
                            })
                          }
                        >
                          {activeGw.accept_applies ? (zh ? "关闭申请码" : "Disable code") : (zh ? "开启申请码" : "Enable code")}
                        </button>
                      </div>
                    )}
                  </div>

                  {activeGw?.role === "admin" ? (
                    <>
                      <form
                        className="input-row"
                        onSubmit={(e) => {
                          e.preventDefault();
                          const h = inviteHandle.trim();
                          if (!h) return;
                          runAction(async () => {
                            await api.invite(activeGw.id, h);
                            setInviteHandle("");
                            await loadMembers(activeGw.id);
                            notify(zh ? `已邀请 ${h}` : `Invited ${h}`);
                          });
                        }}
                      >
                        <input
                          className="input"
                          value={inviteHandle}
                          onChange={(e) => setInviteHandle(e.target.value)}
                          placeholder={zh ? "输入 @handle 发出定向邀请" : "Enter @handle to invite"}
                        />
                        <button className="btn primary" type="submit" disabled={busy}>
                          {zh ? "发送邀请" : "Send Invite"}
                        </button>
                      </form>

                      <div className="table-wrap">
                        <table className="table">
                          <thead>
                            <tr>
                              <th>{zh ? "用户" : "User"}</th>
                              <th>{zh ? "状态" : "Status"}</th>
                              <th className="right">{zh ? "操作" : "Action"}</th>
                            </tr>
                          </thead>
                          <tbody>
                            {members.map((m) => (
                              <tr key={m.user_id}>
                                <td className="mono">
                                  <strong>{m.handle ? `@${m.handle}` : m.name}</strong>
                                </td>
                                <td>
                                  {m.role === "admin" ? (
                                    <span className="badge">{zh ? "管理员" : "Admin"}</span>
                                  ) : m.status === "active" ? (
                                    <span className="badge ok">active</span>
                                  ) : m.status === "pending_admin" ? (
                                    <span className="badge warn">{zh ? "待 Admin 批准" : "Pending approval"}</span>
                                  ) : m.status === "pending_user" ? (
                                    <span className="badge warn">{zh ? "待对方接受" : "Invited"}</span>
                                  ) : (
                                    <span className="badge destructive">{zh ? "已踢出" : "Kicked"}</span>
                                  )}
                                </td>
                                <td className="right">
                                  <div className="row-acts">
                                    {m.status === "pending_admin" && (
                                      <>
                                        <button
                                          className="btn sm primary"
                                          disabled={busy}
                                          onClick={() =>
                                            runAction(async () => {
                                              await api.approve(activeGw.id, m.user_id);
                                              await loadMembers(activeGw.id);
                                              await refreshGateways();
                                            })
                                          }
                                        >
                                          {zh ? "批准" : "Approve"}
                                        </button>
                                        <button
                                          className="btn sm"
                                          disabled={busy}
                                          onClick={() =>
                                            runAction(async () => {
                                              await api.removeMember(activeGw.id, m.user_id);
                                              await loadMembers(activeGw.id);
                                            })
                                          }
                                        >
                                          {zh ? "拒绝" : "Reject"}
                                        </button>
                                      </>
                                    )}
                                    {m.status === "pending_user" && (
                                      <button
                                        className="btn sm"
                                        disabled={busy}
                                        onClick={() =>
                                          runAction(async () => {
                                            await api.removeMember(activeGw.id, m.user_id);
                                            await loadMembers(activeGw.id);
                                          })
                                        }
                                      >
                                        {zh ? "撤回" : "Revoke"}
                                      </button>
                                    )}
                                    {m.status === "active" && m.role !== "admin" && (
                                      <button
                                        className="btn sm destructive"
                                        disabled={busy}
                                        onClick={() =>
                                          runAction(async () => {
                                            await api.removeMember(activeGw.id, m.user_id);
                                            await loadMembers(activeGw.id);
                                            await refreshGateways();
                                            notify(zh ? "已踢出并即时断连" : "Kicked and disconnected");
                                          })
                                        }
                                      >
                                        {zh ? "踢出" : "Kick"}
                                      </button>
                                    )}
                                    {m.status === "kicked" && m.handle && (
                                      <button
                                        className="btn sm"
                                        disabled={busy}
                                        onClick={() =>
                                          runAction(async () => {
                                            await api.invite(activeGw.id, m.handle!);
                                            await loadMembers(activeGw.id);
                                          })
                                        }
                                      >
                                        {zh ? "重新邀请" : "Re-invite"}
                                      </button>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </>
                  ) : (
                    <div className="empty-state">
                      <p>{zh ? "仅 Gateway 管理员可查看并审批完整成员列表。" : "Only Gateway admins can manage members."}</p>
                    </div>
                  )}
                </div>
              )}

              {tab === "gateways" && (
                <>
                  {gwData.invites.length > 0 && (
                    <div className="card">
                      <div className="card-hd">
                        <div className="card-title">{zh ? "待接受的邀请" : "Pending Invites"}</div>
                      </div>
                      <div className="table-wrap">
                        <table className="table">
                          <tbody>
                            {gwData.invites.map((inv) => (
                              <tr key={inv.gateway_id}>
                                <td>
                                  <strong>{inv.gateway_name}</strong>
                                  <div className="muted">
                                    @{inv.invited_by_handle || inv.owner_handle || inv.owner_name}
                                  </div>
                                </td>
                                <td className="right">
                                  <div className="row-acts">
                                    <button
                                      className="btn sm primary"
                                      disabled={busy || !status?.user_id}
                                      onClick={() =>
                                        runAction(async () => {
                                          await api.approve(inv.gateway_id, status!.user_id!);
                                          await refreshGateways();
                                          notify(zh ? `已加入 ${inv.gateway_name}` : `Joined ${inv.gateway_name}`);
                                        })
                                      }
                                    >
                                      {zh ? "接受" : "Accept"}
                                    </button>
                                    <button
                                      className="btn sm"
                                      disabled={busy || !status?.user_id}
                                      onClick={() =>
                                        runAction(async () => {
                                          await api.removeMember(inv.gateway_id, status!.user_id!);
                                          await refreshGateways();
                                        })
                                      }
                                    >
                                      {zh ? "忽略" : "Decline"}
                                    </button>
                                  </div>
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  )}

                  <div className="card">
                    <div className="card-hd">
                      <div>
                        <div className="card-title">{zh ? "我的全部 Gateway（单机互斥运行）" : "My Gateways (One Active At A Time)"}</div>
                        <div className="card-sub">{zh ? "可在本机作为 Gateway 主机启动，或作为 Client 连入朋友的 Gateway" : "Host your own Gateway or connect as a Client"}</div>
                      </div>
                    </div>

                    <form
                      className="input-row"
                      onSubmit={(e) => {
                        e.preventDefault();
                        const name = newGwName.trim();
                        if (!name) return;
                        runAction(async () => {
                          const created = await api.createGateway(name);
                          setNewGwName("");
                          setSelectedGwId(created.id);
                          await refreshGateways();
                          notify(zh ? `已创建 ${created.name}` : `Created ${created.name}`);
                        });
                      }}
                    >
                      <input
                        className="input"
                        value={newGwName}
                        onChange={(e) => setNewGwName(e.target.value)}
                        maxLength={48}
                        placeholder={zh ? "新 Gateway 名称，例如 周末开黑服" : "New Gateway name"}
                      />
                      <button className="btn primary" type="submit" disabled={busy}>
                        <Plus size={13} /> {zh ? "创建 Gateway" : "Create"}
                      </button>
                    </form>

                    <form
                      className="input-row"
                      onSubmit={(e) => {
                        e.preventDefault();
                        const code = joinCodeInput.trim();
                        if (!code) return;
                        runAction(async () => {
                          const res = await api.apply(code);
                          setJoinCodeInput("");
                          await refreshGateways();
                          notify(zh ? `已申请加入 ${res.gateway_name}` : `Applied to ${res.gateway_name}`);
                        });
                      }}
                    >
                      <input
                        className="input"
                        value={joinCodeInput}
                        onChange={(e) => setJoinCodeInput(e.target.value)}
                        placeholder={zh ? "输入申请码加入朋友的 Gateway (GW-XXXX-XXXX)" : "Enter join code (GW-XXXX-XXXX)"}
                      />
                      <button className="btn" type="submit" disabled={busy}>
                        {zh ? "申请加入" : "Apply"}
                      </button>
                    </form>

                    <div className="table-wrap">
                      <table className="table">
                        <thead>
                          <tr>
                            <th>Gateway</th>
                            <th>{zh ? "角色" : "Role"}</th>
                            <th>{zh ? "状态" : "State"}</th>
                            <th className="right">{zh ? "操作" : "Actions"}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {gwData.gateways.map((g) => {
                            const isThisHost = status?.mode === "host" && status.gateway_id === g.id;
                            const isThisClient = status?.mode === "client" && status.gateway_id === g.id;
                            return (
                              <tr key={g.id}>
                                <td>
                                  <strong>{g.name}</strong>
                                  <div className="muted">
                                    {g.join_code ? `${g.join_code} · ` : ""}{g.member_count} {zh ? "位成员" : "members"}
                                  </div>
                                </td>
                                <td><span className="badge">{g.role === "admin" ? "Admin" : (zh ? "成员" : "Member")}</span></td>
                                <td>
                                  {isThisHost ? (
                                    <span className="badge ok">{zh ? "本机 Host 运行中" : "Hosting locally"}</span>
                                  ) : isThisClient ? (
                                    <span className="badge ok">{zh ? "本机已连入" : "Connected"}</span>
                                  ) : g.online ? (
                                    <span className="badge ok">{zh ? "在线" : "Online"}</span>
                                  ) : (
                                    <span className="badge">{zh ? "离线" : "Offline"}</span>
                                  )}
                                </td>
                                <td className="right">
                                  <div className="row-acts">
                                    {isThisHost || isThisClient ? (
                                      <button className="btn sm" onClick={handleStop} disabled={busy}>
                                        {zh ? "停止" : "Stop"}
                                      </button>
                                    ) : (
                                      <>
                                        {g.role === "admin" && (
                                          <button className="btn sm primary" onClick={() => handleStartHost(g.id)} disabled={busy}>
                                            {zh ? "作为 Host 启动" : "Start Host"}
                                          </button>
                                        )}
                                        {g.online && (
                                          <button className="btn sm" onClick={() => handleConnectClient(g.id)} disabled={busy}>
                                            {zh ? "作为 Client 连入" : "Connect"}
                                          </button>
                                        )}
                                      </>
                                    )}
                                    {g.role === "admin" && !isThisHost && (
                                      <button
                                        className="btn sm destructive"
                                        disabled={busy}
                                        onClick={() =>
                                          runAction(async () => {
                                            if (!window.confirm(zh ? `解散 Gateway「${g.name}」？` : `Delete Gateway ${g.name}?`)) return;
                                            await api.deleteGateway(g.id);
                                            await refreshGateways();
                                          })
                                        }
                                      >
                                        {zh ? "删除" : "Delete"}
                                      </button>
                                    )}
                                  </div>
                                </td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </>
              )}
            </>
          )}
        </div>
      </main>
    </div>
  );
}
