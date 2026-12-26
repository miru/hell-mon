// URL が画面の状態。パスが段 (概観、送信元、イベント)、クエリが期間と絞り込みで、
// クエリの名前は API の項目名と同じにしてある。URL を渡せば同じ表示を再現できる。

import { useSyncExternalStore } from "react";

const listeners = new Set<() => void>();

function subscribe(fn: () => void) {
  listeners.add(fn);
  window.addEventListener("popstate", fn);
  return () => {
    listeners.delete(fn);
    window.removeEventListener("popstate", fn);
  };
}

const snapshot = () => window.location.pathname + window.location.search;

export interface Loc {
  path: string;
  params: Record<string, string>;
}

export function useLoc(): Loc {
  const href = useSyncExternalStore(subscribe, snapshot);
  const url = new URL(href, window.location.origin);
  return { path: url.pathname, params: Object.fromEntries(url.searchParams) };
}

export function href(path: string, params: Record<string, string | undefined>): string {
  const search = new URLSearchParams();
  for (const [key, value] of Object.entries(params)) {
    if (value !== undefined && value !== "") search.set(key, value);
  }
  const text = search.toString();
  return path + (text ? `?${text}` : "");
}

export function navigate(to: string, replace = false) {
  if (to === snapshot()) return;
  if (replace) window.history.replaceState(null, "", to);
  else window.history.pushState(null, "", to);
  listeners.forEach((fn) => fn());
  if (!replace) window.scrollTo({ top: 0 });
}

/** 期間と絞り込みだけを残す (ページ固有の項目は落とす) */
export function scope(params: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(params)) {
    if (RANGE_KEYS.includes(key) || isFilterKey(key)) out[key] = value;
  }
  return out;
}

/** 期間だけを残す。書いていなければ空 */
export function rangeOf(params: Record<string, string>): Record<string, string> {
  return Object.fromEntries(Object.entries(params).filter(([key]) => RANGE_KEYS.includes(key)));
}

export const RANGE_KEYS = ["range", "from", "to"];
export const FILTER_KEYS = ["host", "kind", "action", "src_ip", "dst_port", "proto", "severity", "dst_ip", "org", "asn", "q"];

export function isFilterKey(key: string): boolean {
  return FILTER_KEYS.includes(key) || key.startsWith("attr.");
}

export function filtersOf(params: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(params)) if (isFilterKey(key)) out[key] = value;
  return out;
}

export interface Window {
  from: number;
  to: number;
  /** `range=24h` のように「今まで」の期間なら true。新着で動く */
  relative: boolean;
  span: number;
  label: string;
}

export const PRESETS = [
  { id: "1h", label: "1 時間", secs: 3600 },
  { id: "6h", label: "6 時間", secs: 6 * 3600 },
  { id: "24h", label: "24 時間", secs: 86400 },
  { id: "7d", label: "7 日", secs: 7 * 86400 },
  { id: "30d", label: "30 日", secs: 30 * 86400 },
];

/** API に渡す期間の項目。相対の期間はそのまま渡し、「今」はサーバーが決める */
export function rangeQuery(params: Record<string, string>): Record<string, string> {
  if (params.from && params.to) return { from: params.from, to: params.to };
  return { range: params.range ?? "24h" };
}

export function windowOf(params: Record<string, string>, now: number): Window {
  if (params.from && params.to) {
    const from = Number(params.from);
    const to = Number(params.to);
    return { from, to, relative: false, span: to - from, label: "" };
  }
  const preset = PRESETS.find((p) => p.id === params.range) ?? PRESETS[2]!;
  const to = (Math.floor(now / 60) + 1) * 60;
  return { from: to - preset.secs, to, relative: true, span: preset.secs, label: preset.label };
}
