// 地図のためのデータ。形は crates/hell-mon/src/geo.rs と同じ。

import { useEffect, useState } from "react";
import { get, type LogEvent, type TimeRange } from "./api";

export interface Place {
  country_code: string | null;
  country: string | null;
  city: string | null;
  lat: number;
  lon: number;
}

/** アドレスを配っているネットワーク (AS) と、それを持つ組織 */
export interface Network {
  asn: number;
  org: string | null;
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
  /** 宛先のホストごとの件数。多い順 */
  hosts?: { host: string | null; count: number }[];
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

export interface HostHome {
  host: string | null;
  count: number;
  home: Home | null;
}

export interface GeoMap {
  range: TimeRange;
  available: boolean;
  database: { kind: string; built: string | null } | null;
  home: Home | null;
  /** ホストごとの場所。件数の多い順 */
  homes?: HostHome[];
  total: number;
  located: number;
  truncated: boolean;
  places: MapPlace[];
  countries: MapCountry[];
}

/**
 * 地図に出すもの: ファイアウォールが止めた通信 (許可と記録だけのものを除く)、SSH のログインの失敗、
 * nginx と Apache が断った要求、WAF (ModSecurity) が当たった要求、
 * Web 探査で遮断した送信元。
 * ログインの成功や、ふつうに応えた要求は攻撃ではないので出さない
 */
export const ATTACK_FILTER =
  "(kind:firewall AND action:!accept AND action:!log) OR (kind:sshd AND action:!login_ok) OR ((kind:nginx_access OR kind:apache_access) AND attr.status:>=400) OR (kind:webscan_ban AND action:ban) OR kind:modsecurity";

/** 新着のイベントが、地図に出すものかどうか (`ATTACK_FILTER` と同じ決まり) */
export function isAttack(e: LogEvent): boolean {
  if (!e.src_ip) return false;
  if (e.kind === "firewall") return e.action !== "accept" && e.action !== "log";
  if (e.kind === "modsecurity") return true;
  if (e.kind === "sshd") return e.action !== "login_ok";
  if (e.kind === "nginx_access" || e.kind === "apache_access") return Number(e.attrs.status) >= 400;
  if (e.kind === "webscan_ban") return e.action === "ban";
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

// アドレスの場所と組織を引く。同じアドレスは 1 回だけ聞く
const known = new Map<string, Place | null>();
const networks = new Map<string, Network | null>();
/** 1 回の問い合わせで聞けるアドレスの数 (API の上限) */
const LOOKUP_MAX = 200;

export interface GeoLookup {
  places: Record<string, Place | null>;
  networks: Record<string, Network | null>;
}

export async function lookupPlaces(ips: string[]): Promise<Map<string, Place | null>> {
  const missing = [...new Set(ips)].filter((ip) => !known.has(ip));
  if (known.size + missing.length > 20_000) {
    known.clear();
    networks.clear();
  }
  for (let i = 0; i < missing.length; i += LOOKUP_MAX) {
    const part = missing.slice(i, i + LOOKUP_MAX);
    try {
      const res = await get<GeoLookup>("/geo/lookup", { ips: part.join(",") });
      for (const ip of part) {
        known.set(ip, res.places[ip] ?? null);
        networks.set(ip, res.networks[ip] ?? null);
      }
    } catch {
      // 引けなかったぶんは、次に来たときにまた聞く
      break;
    }
  }
  return known;
}

/**
 * 画面に出すアドレスの場所。引けるまでは空で、引けたら描き直す。
 * 内側のアドレスなど、場所の分からないものは null
 */
export function usePlaces(ips: (string | null | undefined)[]): Map<string, Place | null> {
  const list = [...new Set(ips.filter((ip): ip is string => !!ip))].sort();
  const key = list.join(",");
  const [, redraw] = useState(0);
  useEffect(() => {
    if (!key) return;
    const wanted = key.split(",");
    if (wanted.every((ip) => known.has(ip))) return;
    let alive = true;
    void lookupPlaces(wanted).then(() => {
      if (alive) redraw((n) => n + 1);
    });
    return () => {
      alive = false;
    };
  }, [key]);
  return known;
}

/** 画面に出すアドレスの組織。引き方は `usePlaces` と同じで、1 回の問い合わせで両方が届く */
export function useNetworks(ips: (string | null | undefined)[]): Map<string, Network | null> {
  usePlaces(ips);
  return networks;
}

/** 「Example Hosting (AS64500)」のような組織の表示。分からなければ空 */
export function networkLabel(network: Network | null | undefined): string {
  if (!network) return "";
  return network.org ? `${network.org} (AS${network.asn})` : `AS${network.asn}`;
}

/** 「🇳🇱 オランダ」のような国の表示。場所が分からなければ空 */
export function countryLabel(place: Place | null | undefined): string {
  if (!place || (!place.country_code && !place.country)) return "";
  return `${flag(place.country_code)} ${countryName(place.country_code, place.country)}`.trim();
}

/** 「🇳🇱 NL」のような短い国の表示。場所が分からなければ空 */
export function countryCode(place: Place | null | undefined): string {
  if (!place?.country_code) return countryLabel(place);
  return `${flag(place.country_code)} ${place.country_code}`.trim();
}
