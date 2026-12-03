// 送信元アドレスの評判 (VirusTotal)。形は crates/hell-mon/src/reputation.rs と同じ。

import { useEffect, useSyncExternalStore } from "react";
import { get } from "./api";

export type Level = "red" | "yellow" | "green";

export interface IpReputation {
  /** 赤 (危険)、黄 (注意)、緑 (問題なし)。分からなければ null */
  level: Level | null;
  /** checked (引いた)、pending (まだ引いていない)、disabled (API キーが無い) */
  status: "checked" | "pending" | "disabled";
  /** VirusTotal のこのアドレスのページ */
  link: string;
  checked_at: string | null;
}

export const LEVEL_LABEL: Record<Level, string> = { red: "危険", yellow: "注意", green: "問題なし" };

/** 「危険」「未確認」のような、評判の短い名前 */
export function reputationLabel(rep: IpReputation): string {
  if (rep.level) return LEVEL_LABEL[rep.level];
  if (rep.status === "checked") return "記録なし";
  return rep.status === "pending" ? "未確認" : "";
}

/** 「VirusTotal の評判: 危険（12/4 03:10 に確認）」のような説明 */
export function reputationTitle(rep: IpReputation): string {
  const label = reputationLabel(rep);
  if (!label) return "VirusTotal で見る";
  const at = rep.checked_at
    ? `（${new Date(rep.checked_at).toLocaleString("ja-JP", { month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit" })} に確認）`
    : "";
  return `VirusTotal の評判: ${label}${at}`;
}

// 覚えている評判をまとめて聞く。同じアドレスは、しばらくは 1 回だけ聞く
interface Entry {
  rep: IpReputation | null;
  at: number;
}
const known = new Map<string, Entry>();
const queue = new Set<string>();
const listeners = new Set<() => void>();
let version = 0;
let timer = 0;
/** 1 回の問い合わせで聞けるアドレスの数 (API の上限) */
const LOOKUP_MAX = 200;
/** まだ引いていないアドレスは、裏で引かれているかもしれないので 1 分で聞き直す */
const PENDING_TTL = 60_000;
const CHECKED_TTL = 10 * 60_000;

function fresh(entry: Entry | undefined): boolean {
  if (!entry) return false;
  const ttl = entry.rep?.status === "pending" ? PENDING_TTL : CHECKED_TTL;
  return Date.now() - entry.at < ttl;
}

function changed() {
  version += 1;
  for (const listener of listeners) listener();
}

async function flush() {
  timer = 0;
  const ips = [...queue];
  queue.clear();
  if (known.size > 20_000) known.clear();
  for (let i = 0; i < ips.length; i += LOOKUP_MAX) {
    const part = ips.slice(i, i + LOOKUP_MAX);
    try {
      const res = await get<{ reputations: Record<string, IpReputation | null> }>("/reputation", { ips: part.join(",") });
      const at = Date.now();
      for (const ip of part) known.set(ip, { rep: res.reputations[ip] ?? null, at });
    } catch {
      // 聞けなかったぶんは、次に画面に出たときにまた聞く
      break;
    }
  }
  changed();
}

function want(ips: string[]) {
  for (const ip of ips) if (!fresh(known.get(ip))) queue.add(ip);
  // 同じ描画で出てきたアドレスを 1 回の問い合わせにまとめる
  if (queue.size > 0 && !timer) timer = window.setTimeout(() => void flush(), 30);
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

/** 1 つのアドレスを引いた結果を覚える (送信元のページが VirusTotal に問い合わせた結果) */
export function remember(ip: string, rep: IpReputation | null) {
  known.set(ip, { rep, at: Date.now() });
  changed();
}

/**
 * 画面に出すアドレスの評判。覚えているものだけを返し、VirusTotal には問い合わせない。
 * 聞けるまでは空で、聞けたら描き直す。内側のアドレスは null
 */
export function useReputations(ips: (string | null | undefined)[]): (ip: string | null | undefined) => IpReputation | null {
  useSyncExternalStore(subscribe, () => version);
  const key = [...new Set(ips.filter((ip): ip is string => !!ip))].sort().join(",");
  useEffect(() => {
    if (key) want(key.split(","));
  }, [key]);
  return (ip) => (ip ? (known.get(ip)?.rep ?? null) : null);
}
