export type Lang = "zh-CN" | "zh-TW" | "en" | "ja";

export const LANGS: [Lang, string][] = [
  ["zh-CN", "简体中文"],
  ["zh-TW", "繁體中文"],
  ["en", "English"],
  ["ja", "日本語"],
];

export interface Strings {
  brand: string;
  hosting: string;
  stopped: string;
  loading: string;
  subnet: string;
  pc: string;
  udp: string;
  reach: string;
  reachBoth: string;
  reachV6: string;
  reachV4: string;
  reachLan: string;
  lanOnlyHint: (port: number) => string;
  familyMismatchHostV4Hint: (port: number) => string;
  familyMismatchHostV6Hint: (port: number) => string;
  online: string;
  sent: string;
  received: string;
  broadcast: string;
  pps: string;
  device: string;
  account: string;
  virtualIp: string;
  path: string;
  latency: string;
  rate: string;
  gateway: string;
  pathLan: string;
  pathV6: string;
  pathV4: string;
  noDevices: string;
  discoveredTitle: string;
  discoveredClient: string;
  discoveredEndpoints: string;
  discoveredState: string;
  discoveredSeen: string;
  stateConnected: string;
  statePunching: string;
  stateFamilyMismatch: string;
  noDiscovered: string;
  localOnly: string;
  offline: string;
  ended: Record<string, string>;
  endedOther: string;
  language: string;
}

const zhCN: Strings = {
  brand: "Gizlet 虚拟局域网",
  hosting: "托管中",
  stopped: "已停止托管",
  loading: "正在读取…",
  subnet: "网段",
  pc: "这台电脑",
  udp: "UDP 端口",
  reach: "外网直连",
  reachBoth: "公网 IPv6 + IPv4",
  reachV6: "公网 IPv6",
  reachV4: "公网 IPv4",
  reachLan: "仅家里网络",
  lanOnlyHint: (port) =>
    `尚未探测到公网 UDP 端点（STUN / IPv6 / UPnP）。请检查外网 UDP 连通性，或在路由器开启 UPnP / IPv6，或将 UDP ${port} 转发到这台电脑。`,
  familyMismatchHostV4Hint: (port) =>
    `检测到待连接设备与主机公网协议族不匹配（主机仅公网 IPv4，对端仅公网 IPv6），无法跨协议族直接打洞。建议在主机路由器开启原生 IPv6，或在确认主机具备公网 IPv4 后将 UDP ${port} 端口转发到这台电脑。`,
  familyMismatchHostV6Hint: (port) =>
    `检测到待连接设备与主机公网协议族不匹配（主机仅公网 IPv6，对端仅公网 IPv4），无法跨协议族直接打洞。建议在对端网络开启 IPv6，或为主机提供公网 IPv4 并将 UDP ${port} 端口转发到这台电脑。`,
  online: "在线设备",
  sent: "发出",
  received: "收到",
  broadcast: "广播",
  pps: "包/秒",
  device: "设备",
  account: "账号",
  virtualIp: "虚拟 IP",
  path: "链路",
  latency: "延迟",
  rate: "速率（发 / 收）",
  gateway: "网关",
  pathLan: "直连 · 局域网",
  pathV6: "直连 · IPv6",
  pathV4: "直连 · IPv4",
  noDevices: "还没有设备连进来。在掌机的 设置 → 虚拟局域网 里选这个局域网就能连。",
  discoveredTitle: "成员公网端点（UDP 打洞）",
  discoveredClient: "客户端",
  discoveredEndpoints: "上报的公网 / 直连地址",
  discoveredState: "状态",
  discoveredSeen: "最近上报",
  stateConnected: "已直连",
  statePunching: "正在打洞",
  stateFamilyMismatch: "协议族不匹配",
  noDiscovered: "暂无成员上报公网端点。掌机开启虚拟局域网后会自动通过 STUN 上报，网关将定时向这些地址发送打洞包。",
  localOnly: "只能在这台电脑上打开",
  offline: "连不上这个局域网的 gizlet-lan，它可能已经停止托管。",
  ended: {
    taken_over: "这个局域网已经改在另一台电脑上托管。",
    gateway_deleted: "这个局域网已经被删除。",
    unauthorized: "这台电脑的 Gizlet 登录已失效，停止了托管。",
  },
  endedOther: "这个局域网已经停止托管。",
  language: "语言",
};

const zhTW: Strings = {
  brand: "Gizlet 虛擬區域網路",
  hosting: "託管中",
  stopped: "已停止託管",
  loading: "讀取中…",
  subnet: "網段",
  pc: "這台電腦",
  udp: "UDP 連接埠",
  reach: "外網直連",
  reachBoth: "公網 IPv6 + IPv4",
  reachV6: "公網 IPv6",
  reachV4: "公網 IPv4",
  reachLan: "僅家中網路",
  lanOnlyHint: (port) =>
    `尚未偵測到公網 UDP 端點（STUN / IPv6 / UPnP）。請檢查外網 UDP 連線，或在路由器開啟 UPnP / IPv6，或將 UDP ${port} 轉送到這台電腦。`,
  familyMismatchHostV4Hint: (port) =>
    `偵測到待連線裝置與主機公網協定族不匹配（主機僅公網 IPv4，對端僅公網 IPv6），無法跨協定族直接打洞。建議在主機路由器開啟原生 IPv6，或在確認主機具備公網 IPv4 後將 UDP ${port} 連接埠轉送到這台電腦。`,
  familyMismatchHostV6Hint: (port) =>
    `偵測到待連線裝置與主機公網協定族不匹配（主機僅公網 IPv6，對端僅公網 IPv4），無法跨協定族直接打洞。建議在對端網路開啟 IPv6，或為主機提供公網 IPv4 並將 UDP ${port} 連接埠轉送到這台電腦。`,
  online: "線上裝置",
  sent: "送出",
  received: "接收",
  broadcast: "廣播",
  pps: "封包/秒",
  device: "裝置",
  account: "帳號",
  virtualIp: "虛擬 IP",
  path: "連線方式",
  latency: "延遲",
  rate: "速率（送 / 收）",
  gateway: "閘道",
  pathLan: "直連 · 區域網路",
  pathV6: "直連 · IPv6",
  pathV4: "直連 · IPv4",
  noDevices: "還沒有裝置連進來。在掌機的 設定 → 虛擬區域網路 裡選這個區域網路就能連上。",
  discoveredTitle: "成員公網端點（UDP 打洞）",
  discoveredClient: "用戶端",
  discoveredEndpoints: "上報的公網 / 直連位址",
  discoveredState: "狀態",
  discoveredSeen: "最近上報",
  stateConnected: "已直連",
  statePunching: "打洞中",
  stateFamilyMismatch: "協定族不匹配",
  noDiscovered: "尚無成員上報公網端點。掌機開啟虛擬區域網路後會自動透過 STUN 上報，閘道會定時向這些位址送出打洞封包。",
  localOnly: "只能在這台電腦上開啟",
  offline: "連不上這個區域網路的 gizlet-lan，可能已經停止託管。",
  ended: {
    taken_over: "這個區域網路已經改在另一台電腦上託管。",
    gateway_deleted: "這個區域網路已被刪除。",
    unauthorized: "這台電腦的 Gizlet 登入已失效，停止了託管。",
  },
  endedOther: "這個區域網路已停止託管。",
  language: "語言",
};

const en: Strings = {
  brand: "Gizlet Virtual LAN",
  hosting: "Hosting",
  stopped: "Stopped hosting",
  loading: "Loading…",
  subnet: "Subnet",
  pc: "This computer",
  udp: "UDP port",
  reach: "Reachable from the internet",
  reachBoth: "Public IPv6 + IPv4",
  reachV6: "Public IPv6",
  reachV4: "Public IPv4",
  reachLan: "Home network only",
  lanOnlyHint: (port) =>
    `No public UDP endpoint detected via STUN, IPv6, or UPnP. Check outbound UDP access, turn on UPnP or IPv6 on your router, or forward UDP ${port} to this computer.`,
  familyMismatchHostV4Hint: (port) =>
    `Public IP family mismatch detected (this host has IPv4 only, while an unconnected peer has IPv6 only). Direct zero-relay hole-punching requires a shared IP family. Enable native IPv6 on the host router, or forward UDP ${port} to this computer if you have a public IPv4 address.`,
  familyMismatchHostV6Hint: (port) =>
    `Public IP family mismatch detected (this host has IPv6 only, while an unconnected peer has IPv4 only). Direct zero-relay hole-punching requires a shared IP family. Enable IPv6 on the peer's network, or provide a public IPv4 address on this host and forward UDP ${port}.`,
  online: "Devices online",
  sent: "Sent",
  received: "Received",
  broadcast: "Broadcast",
  pps: "pkt/s",
  device: "Device",
  account: "Account",
  virtualIp: "Virtual IP",
  path: "Path",
  latency: "Latency",
  rate: "Rate (out / in)",
  gateway: "Gateway",
  pathLan: "Direct · LAN",
  pathV6: "Direct · IPv6",
  pathV4: "Direct · IPv4",
  noDevices: "No devices yet. On a handheld, pick this LAN in Settings → Virtual LAN.",
  discoveredTitle: "Member public endpoints (UDP hole-punching)",
  discoveredClient: "Client",
  discoveredEndpoints: "Reported public / direct addresses",
  discoveredState: "State",
  discoveredSeen: "Last seen",
  stateConnected: "Connected",
  statePunching: "Punching",
  stateFamilyMismatch: "IP family mismatch",
  noDiscovered: "No member endpoints reported yet. Handhelds report their STUN endpoint when joining, and this gateway punches unconnected addresses.",
  localOnly: "Opens only on this computer",
  offline: "Can't reach this LAN's gizlet-lan. It may have stopped hosting.",
  ended: {
    taken_over: "Another computer is hosting this LAN now.",
    gateway_deleted: "This LAN was deleted.",
    unauthorized: "This computer's Gizlet sign-in is no longer valid, so hosting stopped.",
  },
  endedOther: "This LAN stopped hosting.",
  language: "Language",
};

const ja: Strings = {
  brand: "Gizlet 仮想 LAN",
  hosting: "ホスト中",
  stopped: "ホストを停止しました",
  loading: "読み込み中…",
  subnet: "サブネット",
  pc: "このコンピュータ",
  udp: "UDP ポート",
  reach: "インターネットからの直接接続",
  reachBoth: "グローバル IPv6 + IPv4",
  reachV6: "グローバル IPv6",
  reachV4: "グローバル IPv4",
  reachLan: "家庭内ネットワークのみ",
  lanOnlyHint: (port) =>
    `STUN・IPv6・UPnP によるグローバル UDP エンドポイントを検出できませんでした。外部 UDP 通信を確認するか、ルーターで UPnP / IPv6 を有効にし、または UDP ${port} を転送してください。`,
  familyMismatchHostV4Hint: (port) =>
    `接続待ち端末とホストの公開 IP ファミリーが一致しません（ホストは IPv4 のみ、相手端末は IPv6 のみ）。リレーなしの直接ホールパンチには共通の IP ファミリーが必要です。ホスト側ルーターでネイティブ IPv6 を有効にするか、グローバル IPv4 がある場合は UDP ${port} をこのコンピュータへ転送してください。`,
  familyMismatchHostV6Hint: (port) =>
    `接続待ち端末とホストの公開 IP ファミリーが一致しません（ホストは IPv6 のみ、相手端末は IPv4 のみ）。リレーなしの直接ホールパンチには共通の IP ファミリーが必要です。相手端末側で IPv6 を有効にするか、ホスト側でグローバル IPv4 と UDP ${port} の転送を設定してください。`,
  online: "オンラインの端末",
  sent: "送信",
  received: "受信",
  broadcast: "ブロードキャスト",
  pps: "パケット/秒",
  device: "端末",
  account: "アカウント",
  virtualIp: "仮想 IP",
  path: "経路",
  latency: "遅延",
  rate: "速度（送信 / 受信）",
  gateway: "ゲートウェイ",
  pathLan: "直接 · LAN",
  pathV6: "直接 · IPv6",
  pathV4: "直接 · IPv4",
  noDevices: "まだ端末が接続していません。ハンドヘルドの 設定 → 仮想 LAN でこの LAN を選んでください。",
  discoveredTitle: "メンバーの公開エンドポイント（UDP ホールパンチ）",
  discoveredClient: "クライアント",
  discoveredEndpoints: "報告された公開 / 直接アドレス",
  discoveredState: "状態",
  discoveredSeen: "最終報告",
  stateConnected: "接続済み",
  statePunching: "ホールパンチ中",
  stateFamilyMismatch: "IP ファミリー不一致",
  noDiscovered: "報告されたメンバーエンドポイントはまだありません。ハンドヘルドが仮想 LAN に接続すると STUN 経由で自動報告され、ゲートウェイが定期的にパンチパケットを送信します。",
  localOnly: "このコンピュータでのみ開けます",
  offline: "この LAN の gizlet-lan に接続できません。ホストが停止した可能性があります。",
  ended: {
    taken_over: "この LAN は別のコンピュータでホストされています。",
    gateway_deleted: "この LAN は削除されました。",
    unauthorized: "このコンピュータの Gizlet のサインインが無効になったため、ホストを停止しました。",
  },
  endedOther: "この LAN のホストは停止しました。",
  language: "言語",
};

export const STRINGS: Record<Lang, Strings> = { "zh-CN": zhCN, "zh-TW": zhTW, en, ja };

/** Picks a language from `?lang=`, then the browser's preferences. */
export function initialLang(search: string, preferred: readonly string[]): Lang {
  const pick = (raw: string | null | undefined): Lang | null => {
    if (!raw) return null;
    const v = raw.toLowerCase();
    if (v.startsWith("zh")) {
      return v.includes("tw") || v.includes("hk") || v.includes("mo") || v.includes("hant") ? "zh-TW" : "zh-CN";
    }
    if (v.startsWith("ja")) return "ja";
    if (v.startsWith("en")) return "en";
    return null;
  };
  const fromQuery = pick(new URLSearchParams(search).get("lang"));
  if (fromQuery) return fromQuery;
  for (const p of preferred) {
    const l = pick(p);
    if (l) return l;
  }
  return "en";
}
