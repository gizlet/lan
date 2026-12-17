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
    `外网的掌机连不进来。打开路由器的 UPnP 或 IPv6，或者把 UDP ${port} 转发到这台电脑。`,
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
    `外網的掌機連不進來。開啟路由器的 UPnP 或 IPv6，或把 UDP ${port} 轉送到這台電腦。`,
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
    `Handhelds outside your home network can't connect. Turn on UPnP or IPv6 on your router, or forward UDP ${port} to this computer.`,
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
    `家の外のハンドヘルドは接続できません。ルーターの UPnP か IPv6 を有効にするか、UDP ${port} をこのコンピュータに転送してください。`,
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
