import { useState, type FormEvent } from "react";
import { login } from "../auth";

/** ユーザー名とパスワードの入力。サーバーにユーザーがいて、まだログインしていないときに出す */
export function Login() {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const ready = username.trim() !== "" && password !== "";

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!ready || busy) return;
    setBusy(true);
    const failed = await login(username.trim(), password);
    setError(failed);
    if (failed) setPassword("");
    setBusy(false);
  };

  return (
    <main className="login">
      <form className="login-card" onSubmit={submit}>
        <h1 className="login-title">hell-mon</h1>
        <label className="login-label" htmlFor="username">
          ユーザー名
        </label>
        <input
          id="username"
          className="login-input"
          type="text"
          autoComplete="username"
          autoCapitalize="none"
          autoFocus
          spellCheck={false}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
        />
        <label className="login-label" htmlFor="password">
          パスワード
        </label>
        <input
          id="password"
          className="login-input"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        {error && (
          <p className="login-error" role="alert">
            {error}
          </p>
        )}
        <button className="login-button" type="submit" disabled={busy || !ready}>
          {busy ? "確かめています" : "ログイン"}
        </button>
        <p className="login-hint">
          ユーザーは、管理者が画面の「アカウント」か、サーバーで <code>hell-mon user add 名前</code>{" "}
          を実行して作ります。
        </p>
      </form>
    </main>
  );
}
