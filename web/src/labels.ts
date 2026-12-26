// 画面に出す名前と色。色はログの種類に固定で、並びや絞り込みが変わっても変えない。

import type { Key } from "./api";

export const KINDS = ["firewall", "sshd", "sudo", "nginx_access", "webscan", "webscan_ban", "portscan_ban", "modsecurity", "selinux", "apparmor", "apache_access"];

/** 種類ごとの色の枠。枠が 8 つしかないので、nginx と Apache のアクセスログ、SELinux と AppArmor、2 つの遮断は同じ色にする */
const KIND_SLOT: Record<string, number> = {
  firewall: 1,
  sshd: 2,
  sudo: 3,
  nginx_access: 4,
  apache_access: 4,
  webscan: 5,
  webscan_ban: 6,
  portscan_ban: 6,
  modsecurity: 7,
  selinux: 8,
  apparmor: 8,
};

const KIND_LABEL: Record<string, string> = {
  firewall: "ファイアウォール",
  sshd: "SSH",
  sudo: "sudo",
  nginx_access: "nginx",
  apache_access: "Apache",
  modsecurity: "WAF (ModSecurity)",
  selinux: "SELinux",
  apparmor: "AppArmor",
  webscan: "Web 探査の印",
  webscan_ban: "Web 探査の遮断",
  portscan_ban: "ポート走査の遮断",
};

const ACTION_LABEL: Record<string, string> = {
  drop: "遮断",
  reject: "拒否して返答",
  accept: "許可",
  log: "記録",
  block: "遮断",
  detect: "検知",
  denied: "拒否",
  allowed: "記録だけ (complain)",
  ban: "遮断の登録",
  login_ok: "ログイン成功",
  login_fail: "ログイン失敗",
  invalid_user: "存在しないユーザー",
  sudo: "コマンド実行",
  sudo_denied: "実行の拒否",
  request: "リクエスト",
  probe: "探査",
  trap: "無い機器の探査",
  bad: "壊れた要求",
  waf: "WAF が止めた",
  attack: "攻撃",
  notfound: "存在しないパス",
  ban_net: "/24 ごと登録",
  restore: "登録の復元",
  skip: "登録しない",
  watch: "登録せず記録だけ",
  start: "起動",
  error: "エラー",
};

const FIELD_LABEL: Record<string, string> = {
  host: "ホスト",
  kind: "種類",
  action: "動き",
  src_ip: "送信元",
  dst_ip: "宛先",
  dst_port: "宛先ポート",
  proto: "プロトコル",
  severity: "重さ",
  org: "送信元の組織",
  asn: "送信元の AS 番号",
  q: "含む文字",
  "attr.rule": "ルール",
  "attr.direction": "向き",
  "attr.in_if": "受信インターフェース",
  "attr.out_if": "送信インターフェース",
  "attr.mark": "マーク",
  "attr.icmp_type": "ICMP の種類",
  "attr.tcp_flags": "TCP フラグ",
  "attr.user": "ユーザー",
  "attr.method": "方式",
  "attr.invalid_user": "存在しないユーザー",
  "attr.tailnet": "Tailscale 経由",
  "attr.trusted": "信頼するネットワークから",
  "attr.key_type": "鍵の種類",
  "attr.key_fingerprint": "鍵の指紋",
  "attr.run_as": "実行ユーザー",
  "attr.command": "コマンド",
  "attr.tty": "端末",
  "attr.pwd": "作業フォルダ",
  "attr.reason": "理由",
  "attr.path": "パス",
  "attr.status": "ステータス",
  "attr.http_version": "HTTP の版",
  "attr.request": "リクエスト行",
  "attr.bytes": "バイト数",
  "attr.referer": "リファラー",
  "attr.user_agent": "User-Agent",
  "attr.remote_user": "認証ユーザー",
  "attr.class": "印",
  "attr.hits": "回数",
  "attr.prefix": "範囲",
  "attr.sources": "送信元の数",
  "attr.remaining": "残りの秒数",
  "attr.seconds": "遮断の秒数",
  "attr.times": "続けて何回目か",
  "attr.message": "本文",
  "attr.zone": "ゾーン",
  "attr.policy": "ポリシー",
  "attr.server": "Web サーバー",
  "attr.rule_id": "ルール id",
  "attr.msg": "ルールの説明",
  "attr.rule_severity": "ルールの重さ",
  "attr.phase": "段階",
  "attr.uri": "URI",
  "attr.hostname": "ホスト名 (Host)",
  "attr.data": "当たった値",
  "attr.tags": "タグ",
  "attr.unique_id": "要求の id",
  "attr.permission": "操作",
  "attr.comm": "プロセス",
  "attr.source_type": "プロセスのタイプ",
  "attr.target_type": "対象のタイプ",
  "attr.tclass": "対象の種類",
  "attr.name": "対象の名前",
  "attr.permissive": "permissive で通した",
  "attr.profile": "プロファイル",
  "attr.operation": "処理の種類",
  "attr.capability": "特権",
  "attr.family": "通信の種類",
  "attr.sock_type": "ソケットの種類",
  "attr.peer": "相手",
  "attr.info": "補足",
};

// 地図の凡例に出す、攻撃としての呼び名
const ATTACK_LABEL: Record<string, string> = {
  firewall: "ファイアウォールが止めた通信",
  sshd: "SSH のログインの試み",
  nginx_access: "Web の探り (断った要求)",
  apache_access: "Web の探り (Apache が断った要求)",
  modsecurity: "WAF が当たった要求",
  webscan_ban: "Web 探査で遮断した送信元",
};

export const attackLabel = (kind: string) => ATTACK_LABEL[kind] ?? (KIND_LABEL[kind] ?? kind);
export const kindLabel = (kind: string) => KIND_LABEL[kind] ?? kind;
export const actionLabel = (action: string | null) => (action ? (ACTION_LABEL[action] ?? action) : "その他");
export const fieldLabel = (field: string) => FIELD_LABEL[field] ?? field.replace(/^attr\./, "");

export function valueLabel(field: string, value: Key): string {
  if (value === null) return "（なし）";
  if (field === "kind") return kindLabel(String(value));
  if (field === "action") return actionLabel(String(value));
  if (typeof value === "boolean") return value ? "はい" : "いいえ";
  return String(value);
}

/** 絞り込みの値として URL に入れる文字列 */
export const filterValue = (value: Key) => String(value);

// 種類ごとの色の枠 (KIND_SLOT)。それ以外の種類は名前から選ぶ
const SLOT_COUNT = 8;

export function kindSlot(kind: string): number {
  const known = KIND_SLOT[kind];
  if (known) return known;
  // 定義ファイルの形式など、ほかの種類は名前から枠を選ぶ
  let hash = 0;
  for (const ch of kind) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
  return 1 + (hash % SLOT_COUNT);
}

export const kindVar = (kind: string) => `var(--series-${kindSlot(kind)})`;

/** キャンバスに描くために、CSS の変数から今のテーマの色を読む */
export function cssColor(name: string): string {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

export const kindColor = (kind: string) => cssColor(`--series-${kindSlot(kind)}`);

const num = new Intl.NumberFormat("ja-JP");
export const fmt = (n: number) => num.format(n);

const dateTime = new Intl.DateTimeFormat("ja-JP", {
  month: "numeric",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
});
const dateMinute = new Intl.DateTimeFormat("ja-JP", {
  month: "numeric",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
});
const timeOnly = new Intl.DateTimeFormat("ja-JP", { hour: "2-digit", minute: "2-digit" });
const dayOnly = new Intl.DateTimeFormat("ja-JP", { month: "numeric", day: "numeric", weekday: "short" });

export const fmtDateTime = (d: Date | string | number) => dateTime.format(new Date(d));
export const fmtMinute = (d: Date | string | number) => dateMinute.format(new Date(d));
export const fmtTime = (d: Date | string | number) => timeOnly.format(new Date(d));
export const fmtDay = (d: Date | string | number) => dayOnly.format(new Date(d));

export function fmtSpan(secs: number): string {
  if (secs >= 86400) return `${Math.round(secs / 86400)} 日`;
  if (secs >= 3600) return `${Math.round(secs / 3600)} 時間`;
  return `${Math.max(1, Math.round(secs / 60))} 分`;
}

/** ログの中の文字列は外から来る。HTML として挿し込む場所では必ずこれを通す */
export function esc(text: unknown): string {
  return String(text).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
}
