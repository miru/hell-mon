// 地図のためのデータ。形は crates/hell-mon/src/geo.rs と同じ。

import { get, type LogEvent, type TimeRange } from "./api";

export interface Place {
  country_code: string | null;
  country: string | null;
  city: string | null;
  lat: number;
  lon: number;
}

export interface MapGroup {
  kind: string;
  action: string | null;
  count: number;
}

export interface MapPlace extends Place {
  count: number;
  src_ips: number;
  groups: MapGroup[];
  top_ips: { ip: string; count: number }[];
}

export interface MapCountry {
  code: string | null;
  name: string | null;
  count: number;
  src_ips: number;
  groups: MapGroup[];
}

export interface Home {
  lat: number;
  lon: number;
  label: string | null;
  source: string;
}

export interface GeoMap {
  range: TimeRange;
  available: boolean;
  database: { kind: string; built: string | null } | null;
  home: Home | null;
  total: number;
  located: number;
  truncated: boolean;
  places: MapPlace[];
  countries: MapCountry[];
}

/**
 * 地図に出すもの: ファイアウォールが止めた通信、SSH のログインの失敗、nginx が断った要求。
 * ログインの成功や、ふつうに応えた要求は攻撃ではないので出さない
 */
export const ATTACK_FILTER =
  "kind:firewall OR (kind:sshd AND action:!login_ok) OR (kind:nginx_access AND attr.status:>=400)";

/** 新着のイベントが、地図に出すものかどうか (`ATTACK_FILTER` と同じ決まり) */
export function isAttack(e: LogEvent): boolean {
  if (!e.src_ip) return false;
  if (e.kind === "firewall") return true;
  if (e.kind === "sshd") return e.action !== "login_ok";
  if (e.kind === "nginx_access") return Number(e.attrs.status) >= 400;
  return false;
}

/** 場所を見分けるキー。URL にも入れる */
export function placeKey(p: Place): string {
  return `${p.country_code ?? "-"}|${p.city ?? `@${p.lat.toFixed(1)},${p.lon.toFixed(1)}`}`;
}

let regionNames: Intl.DisplayNames | null = null;

/** 国の名前。コードから日本語の名前を作り、作れなければデータベースの名前を使う */
export function countryName(code: string | null, fallback?: string | null): string {
  if (code) {
    try {
      regionNames ??= new Intl.DisplayNames(["ja"], { type: "region" });
      const name = regionNames.of(code);
      if (name && name !== code) return name;
    } catch {
      // 知らないコードはそのまま下へ
    }
  }
  return fallback ?? code ?? "国が分からない";
}

/** 国旗の絵文字。2 文字のコードでなければ空 */
export function flag(code: string | null): string {
  if (!code || !/^[A-Z]{2}$/.test(code)) return "";
  return String.fromCodePoint(...[...code].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
}

/** 「オランダ · Amsterdam」のような場所の名前 */
export function placeName(p: Place): string {
  const country = countryName(p.country_code, p.country);
  return p.city ? `${country} · ${p.city}` : country;
}

const PORTS: Record<number, string> = {
  21: "FTP",
  22: "SSH",
  23: "Telnet",
  25: "SMTP",
  53: "DNS",
  80: "HTTP",
  110: "POP3",
  123: "NTP",
  143: "IMAP",
  161: "SNMP",
  443: "HTTPS",
  445: "SMB",
  1433: "SQL Server",
  1723: "PPTP",
  2222: "SSH (別ポート)",
  2375: "Docker",
  3306: "MySQL",
  3389: "リモートデスクトップ",
  5060: "SIP",
  5432: "PostgreSQL",
  5900: "VNC",
  6379: "Redis",
  8080: "HTTP (別ポート)",
  8443: "HTTPS (別ポート)",
  9200: "Elasticsearch",
  27017: "MongoDB",
};

/** よく狙われるポートの、ふつうの使い道 */
export const portName = (port: number): string | null => PORTS[port] ?? null;

// 新着のイベントの送信元を引く。同じアドレスは 1 回だけ聞く
const known = new Map<string, Place | null>();

export async function lookupPlaces(ips: string[]): Promise<Map<string, Place | null>> {
  const missing = [...new Set(ips)].filter((ip) => !known.has(ip)).slice(0, 200);
  if (missing.length) {
    try {
      const res = await get<{ places: Record<string, Place | null> }>("/geo/lookup", { ips: missing.join(",") });
      for (const ip of missing) known.set(ip, res.places[ip] ?? null);
      if (known.size > 20_000) known.clear();
    } catch {
      // 引けなかったぶんは、次に来たときにまた聞く
    }
  }
  return known;
}
