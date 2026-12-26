// 画面のログイン。サーバーにユーザーがいるときだけ、ユーザー名とパスワードを入力してもらう。
// パスワードはサーバーに渡してクッキーに引き換えるだけで、画面には残さない
// (クッキーはスクリプトから読めない)。

import { useSyncExternalStore } from "react";

/** checking: 確かめている / open: 認証なしで使える / in: ログインしている / out: ログインが要る */
export type AuthState = "checking" | "open" | "in" | "out";

export type Role = "admin" | "viewer";

export interface Me {
  name: string;
  role: Role;
}

let state: AuthState = "checking";
let me: Me | null = null;
let audit = false;
let control: string[] = [];
const listeners = new Set<() => void>();

function set(next: AuthState, user: Me | null = null, findings = false, hosts: string[] = []) {
  const same = control.join("\n") === hosts.join("\n") && audit === findings;
  if (state === next && me?.name === user?.name && me?.role === user?.role && same) return;
  state = next;
  me = user;
  audit = findings;
  if (!same) control = hosts;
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

/** ログインしているユーザー。認証なしで動いているときは null */
export function useMe(): Me | null {
  return useSyncExternalStore(subscribe, () => me);
}

/** 監査の結果を読めるか。サーバーが決め、読めない人には入口を出さない */
export function useAudit(): boolean {
  return useSyncExternalStore(subscribe, () => audit);
}

/** 手動で遮断し、解除できるサーバー。サーバーが決め、できない人には空なので、ボタンを出さない */
export function useControlHosts(): string[] {
  return useSyncExternalStore(subscribe, () => control);
}

export async function checkSession(): Promise<void> {
  try {
    const res = await fetch("/api/v1/session", { headers: { accept: "application/json" } });
    const body = (await res.json()) as {
      auth_required: boolean;
      authenticated: boolean;
      user: Me | null;
      audit_findings: boolean;
      control_hosts: string[];
    };
    if (!body.auth_required) set("open", null, body.audit_findings, body.control_hosts);
    else if (body.authenticated) set("in", body.user, body.audit_findings, body.control_hosts);
    else set("out");
  } catch {
    // 確かめられないときは画面を出し、個々の読み込みの失敗として見せる
    set("open");
  }
}

/** API が 401 を返した。セッションが切れたか、止められた */
export function markSignedOut() {
  set("out");
}

/** 成功なら null、失敗なら見せる文 */
export async function login(username: string, password: string): Promise<string | null> {
  try {
    const res = await fetch("/api/v1/session", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ username, password }),
    });
    if (res.status === 204) {
      await checkSession();
      return null;
    }
    if (res.status === 401) return "ユーザー名かパスワードが違います。";
    if (res.status === 429) return "間違えた回数が多すぎます。5 分ほど待ってから試してください。";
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
