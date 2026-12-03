// 画面のログイン。サーバーにトークンが登録してあるときだけ、トークンを 1 回入力してもらう。
// トークンはサーバーに渡してクッキーに引き換えるだけで、画面には残さない
// (クッキーはスクリプトから読めない)。

import { useSyncExternalStore } from "react";

/** checking: 確かめている / open: 認証なしで使える / in: ログインしている / out: トークンが要る */
export type AuthState = "checking" | "open" | "in" | "out";

let state: AuthState = "checking";
const listeners = new Set<() => void>();

function set(next: AuthState) {
  if (state === next) return;
  state = next;
  listeners.forEach((fn) => fn());
}

const subscribe = (fn: () => void) => {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
};

export function useAuth(): AuthState {
  return useSyncExternalStore(subscribe, () => state);
}

export async function checkSession(): Promise<void> {
  try {
    const res = await fetch("/api/v1/session", { headers: { accept: "application/json" } });
    const body = (await res.json()) as { auth_required: boolean; authenticated: boolean };
    set(!body.auth_required ? "open" : body.authenticated ? "in" : "out");
  } catch {
    // 確かめられないときは画面を出し、個々の読み込みの失敗として見せる
    set("open");
  }
}

/** API が 401 を返した。セッションが切れたか、サーバーが再起動した */
export function markSignedOut() {
  set("out");
}

/** 成功なら null、失敗なら見せる文 */
export async function login(token: string): Promise<string | null> {
  try {
    const res = await fetch("/api/v1/session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ token }),
    });
    if (res.status === 204) {
      set("in");
      return null;
    }
    if (res.status === 401) return "トークンが正しくありません。";
    return `ログインできませんでした (HTTP ${res.status})。`;
  } catch {
    return "サーバーに届きませんでした。";
  }
}

export async function logout(): Promise<void> {
  try {
    await fetch("/api/v1/session", { method: "DELETE" });
  } catch {
    // 届かなくても、画面はログアウトした状態にする
  }
  set("out");
}
