// 新着の受け取り。サーバーが 1 秒に 1 回まで、まとめて送ってくる (Server-Sent Events)。
// 「一時停止」のあいだは接続を切り、画面を止めたまま読めるようにする。

import { useEffect, useSyncExternalStore } from "react";
import { apiUrl, type Batch } from "./api";

type State = { on: boolean; connected: boolean; now: number };

let state: State = { on: readPref(), connected: false, now: Math.floor(Date.now() / 1000) };
const stateListeners = new Set<() => void>();
const batchListeners = new Set<(batch: Batch) => void>();
let source: EventSource | null = null;

function readPref(): boolean {
  try {
    return localStorage.getItem("hell-mon.live") !== "off";
  } catch {
    return true;
  }
}

function set(next: Partial<State>) {
  state = { ...state, ...next };
  stateListeners.forEach((fn) => fn());
}

function connect() {
  if (source || !state.on) return;
  source = new EventSource(apiUrl("/stream"));
  source.onopen = () => set({ connected: true });
  source.onerror = () => {
    // ふつうはブラウザが自分でつなぎ直す。断られたとき (401 など) はつなぎ直さないので、
    // 次に connect を呼べるように片付ける
    if (source?.readyState === EventSource.CLOSED) source = null;
    set({ connected: false });
  };
  source.addEventListener("batch", (e) => {
    try {
      const batch = JSON.parse((e as MessageEvent<string>).data) as Batch;
      batchListeners.forEach((fn) => fn(batch));
    } catch {
      // 壊れた 1 回分は捨てる
    }
  });
}

function disconnect() {
  source?.close();
  source = null;
  set({ connected: false });
}

export function setLive(on: boolean) {
  try {
    localStorage.setItem("hell-mon.live", on ? "on" : "off");
  } catch {
    // 覚えられなくても動く
  }
  set({ on, now: Math.floor(Date.now() / 1000) });
  if (on) connect();
  else disconnect();
}

/** 「今」を進める。相対の期間 (直近 24 時間など) の窓がこれで動く */
export function touchNow() {
  set({ now: Math.floor(Date.now() / 1000) });
}

const subscribe = (fn: () => void) => {
  stateListeners.add(fn);
  return () => {
    stateListeners.delete(fn);
  };
};

export function useLive(): State {
  const s = useSyncExternalStore(subscribe, () => state);
  useEffect(() => {
    connect();
  }, []);
  return s;
}

/** ログインし直したあとなどに、つなぎ直す */
export function reconnect() {
  disconnect();
  connect();
}

export function useBatches(fn: (batch: Batch) => void) {
  useEffect(() => {
    batchListeners.add(fn);
    return () => {
      batchListeners.delete(fn);
    };
  }, [fn]);
}

export const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
