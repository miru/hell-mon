// 画面が使う API (`/api/v1`)。形は crates/hell-mon/src/query.rs と同じ。

import { markSignedOut } from "./auth";

export type Key = string | number | boolean | null;

export interface TimeRange {
  from: number;
  to: number;
}

export interface GroupCount {
  kind: string;
  action: string | null;
  count: number;
  previous: number;
}

export interface HostCount {
  host: string | null;
  count: number;
  previous: number;
}

export interface HostInfo {
  host: string | null;
  events: number;
  first_seen: string | null;
  last_seen: string | null;
}

/** ログが届いているか。設定で見張りを切っていれば null */
export interface ArrivalStatus {
  state: "ok" | "silent" | "missing";
  max_silent_minutes: number;
  silent: { host: string | null; last_seen: string | null }[];
  message: string | null;
}

/** 毎日の監査 (hell-audit) が止まっていないか。設定に [audit] が無ければ null */
export interface AuditStatus {
  state: "ok" | "stale" | "missing" | "unreadable";
  finished_at: string | null;
  max_age_hours: number;
  message: string | null;
}

export type AuditSeverity = "info" | "warning" | "critical";

/** 監査で見つかった問題。文は監査されるサーバーから来たものを含む */
export interface Finding {
  id: string;
  module: string;
  code: string;
  severity: AuditSeverity;
  subject: string;
  message: string;
  change: "new" | "continuing" | null;
  acknowledged: { severity: AuditSeverity; reason: string; until: string } | null;
}

export interface AuditHost {
  name: string;
  state: "ok" | "warning" | "critical";
  os: string | null;
  last_report: string | null;
  cve_checked_at: string | null;
  findings: Finding[];
  resolved: Finding[];
}

/** 1 日分の監査の結果。設定に [audit] out が無ければ null */
export interface AuditFindings {
  dates: string[];
  date: string | null;
  generated_at: string | null;
  hosts: AuditHost[];
  message: string | null;
}

/** 1 行の文。同じ書き方が続くところで区切ってある */
export type ReportLine = { style: "plain" | "strong" | "code"; text: string }[];

/** hell-audit のレポートの 1 まとまり。形は crates/hell-mon/src/report.rs と同じ */
export type ReportBlock =
  | { type: "heading"; level: number; text: ReportLine }
  | { type: "paragraph"; text: ReportLine }
  | { type: "table"; header: ReportLine[]; rows: ReportLine[][] }
  | { type: "list"; items: ReportLine[] }
  | { type: "details"; summary: ReportLine; items: ReportLine[] };

/** 1 日分の、AI の見立ての入ったレポート。設定に [audit] out が無ければ null */
export interface AuditReport {
  dates: string[];
  date: string | null;
  opinion: ReportBlock[];
  rest: ReportBlock[];
  message: string | null;
}

export interface Summary {
  range: TimeRange;
  total: number;
  previous_total: number;
  unique_src_ips: number;
  previous_unique_src_ips: number;
  groups: GroupCount[];
  hosts: HostCount[];
  parse_errors: number;
  last_event_ts: string | null;
}

export interface AggregateRow {
  t?: number;
  keys: Key[];
  value: number;
}

export interface AggregateResult {
  range: TimeRange;
  bucket: number | null;
  group_by: string[];
  table: string;
  rows: AggregateRow[];
}

export interface LogEvent {
  id: number;
  ts: string;
  source: string;
  kind: string;
  action: string | null;
  severity: string;
  host: string | null;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  proto: string | null;
  attrs: Record<string, Key>;
  raw: string;
}

export interface EventPage {
  events: LogEvent[];
  next_cursor: string | null;
}

/** 遮断した仕組み */
export type Mechanism = "webscan" | "portscan" | "scanblock" | "geoblock" | "manual";

/** 遮断の前に正常に使えていた記録。あれば誤検知かもしれない */
export interface PriorUse {
  code: "web" | "web_net" | "login";
  text: string;
  count: number;
  first_seen: string;
  last_seen: string;
}

/** 遮断 1 件。形は crates/hell-mon/src/blocks.rs と同じ */
export interface Block {
  mechanism: Mechanism;
  /** address は個別、net は範囲 (/24、/64)、list は期限の無い一覧 */
  scope: "address" | "net" | "list";
  target: string;
  prefix: number | null;
  host: string | null;
  status: "active" | "expired" | "lifted" | "replaced" | "listed" | "failed" | "unknown";
  blocked_at: string | null;
  blocked_at_estimated: boolean;
  expires_at: string | null;
  ended_at: string | null;
  reason: {
    code: string;
    text: string;
    hits: number | null;
    times: number | null;
    sources: number | null;
    ports: number[];
    paths: string[];
    rules: { rule_id: string | null; msg: string | null; uri: string | null }[];
    addresses: string[];
  };
  country_code: string | null;
  country: string | null;
  city: string | null;
  /** アドレスを配っている組織。範囲では、先頭のアドレスのもの */
  asn: number | null;
  org: string | null;
  drops: { direction: string; count: number; first_seen: string; last_seen: string } | null;
  event_id: number | null;
  prior_use: PriorUse[];
  /** 誰が、なぜ遮断し、解除したか。画面から命じたもので、管理者のときだけ */
  manual: {
    by: string | null;
    note: string | null;
    ended_by: string | null;
    ended_note: string | null;
    problem: string | null;
  } | null;
}

/** 遮断する前に確かめること。形は crates/hell-mon/src/web/control.rs と同じ */
export interface ControlCheck {
  target: string;
  country_code: string | null;
  country: string | null;
  asn: number | null;
  org: string | null;
  hosts: {
    host: string;
    prior_use: PriorUse[];
    active: { mechanism: Mechanism; target: string; expires_at: string | null }[];
  }[];
  max_hours: number;
  default_hours: number;
}

/** サーバーに命じた結果 */
export interface OrderResult {
  action: "block" | "unblock" | "release";
  host: string;
  target: string;
  state: "done" | "not_found" | "failed" | "unknown";
  message: string;
  covered: Mechanism[];
  expires_at: string | null;
}

/** 遮断の原因と、それによる遮断の数 */
export interface BlockCause {
  code: string;
  rule_id: string | null;
  msg: string | null;
  path: string | null;
  blocks: number;
  targets: string[];
}

export interface BlockPage {
  range: TimeRange;
  total: number;
  counts: { mechanism: Block["mechanism"]; count: number }[];
  blocks: Block[];
  next_offset: number | null;
  hours: { webscan: number; portscan: number };
  /** `prior_use` で絞ったときだけ */
  causes: BlockCause[] | null;
}

export interface IpProfile {
  ip: string;
  first_seen: string | null;
  last_seen: string | null;
  total: number;
  groups: AggregateRow[];
}

export interface Column {
  name: string;
  type: string;
  rollup: boolean;
  description: string;
}

export interface FieldSpec {
  name: string;
  type: string;
  description: string;
}

export interface Sources {
  columns: Column[];
  geoip: { kind: string; built: string | null } | null;
  /** 送信元の組織を引くデータベース。無ければ null */
  asn: { kind: string; built: string | null } | null;
  parsers: { id: string; version: string; programs: string[]; fields: FieldSpec[] }[];
  pipelines: { pipeline: string; files: number; bytes_read: number; updated_at: string | null }[];
  parse_errors: { total: number; recent: unknown[] };
}

export interface Batch {
  count: number;
  last_id: number;
  events: LogEvent[];
}

export type Query = Record<string, string | number | undefined | null>;

export function apiUrl(path: string, query: Query = {}): string {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
  }
  const text = params.toString();
  return `/api/v1${path}${text ? `?${text}` : ""}`;
}

export async function get<T>(path: string, query: Query = {}, signal?: AbortSignal): Promise<T> {
  const res = await fetch(apiUrl(path, query), { signal, headers: { accept: "application/json" } });
  if (!res.ok) {
    if (res.status === 401) markSignedOut();
    let message = `HTTP ${res.status}`;
    try {
      const body = (await res.json()) as { error?: { message?: string } };
      if (body.error?.message) message = body.error.message;
    } catch {
      // JSON でない失敗はステータスだけ伝える
    }
    throw new Error(message);
  }
  return (await res.json()) as T;
}

/** 書き込む呼び出し (POST / PUT / PATCH / DELETE)。答えの本文があれば返す。失敗はサーバーの文で投げる */
export async function send<T = null>(method: string, path: string, body?: unknown): Promise<T> {
  const res = await fetch(apiUrl(path), {
    method,
    headers:
      body === undefined
        ? { accept: "application/json" }
        : { accept: "application/json", "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    if (res.status === 401) markSignedOut();
    let message = `HTTP ${res.status}`;
    try {
      const b = (await res.json()) as { error?: { message?: string } };
      if (b.error?.message) message = b.error.message;
    } catch {
      // JSON でない失敗はステータスだけ伝える
    }
    throw new Error(message);
  }
  if (res.status === 204) return null as T;
  return (await res.json()) as T;
}

export interface UserInfo {
  name: string;
  role: "admin" | "viewer";
  disabled: boolean;
  has_password: boolean;
  created_at: number;
  last_login_at: number | null;
  tokens: number;
  sessions: number;
}

export interface TokenInfo {
  id: number;
  user: string;
  name: string;
  created_at: number;
  last_used_at: number | null;
}

export interface NewToken {
  id: number;
  user: string;
  name: string;
  token: string;
}
