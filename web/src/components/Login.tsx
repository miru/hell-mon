import { useState, type FormEvent } from "react";
import { login } from "../auth";

/** トークンの入力。サーバーにトークンが登録してあり、まだログインしていないときに出す */
export function Login() {
  const [token, setToken] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token.trim() || busy) return;
    setBusy(true);
    setError(await login(token.trim()));
    setBusy(false);
  };

  return (
    <main className="login">
      <form className="login-card" onSubmit={submit}>
        <h1 className="login-title">hell-mon</h1>
        <label className="login-label" htmlFor="token">
          API トークン
        </label>
        <input
          id="token"
          className="login-input"
          type="password"
          autoComplete="current-password"
          autoFocus
          spellCheck={false}
          value={token}
          onChange={(e) => setToken(e.target.value)}
        />
        {error && (
          <p className="login-error" role="alert">
            {error}
          </p>
        )}
        <button className="login-button" type="submit" disabled={busy || !token.trim()}>
          {busy ? "確かめています" : "開く"}
        </button>
        <p className="login-hint">
          トークンは、サーバーで <code>hell-mon token add 名前</code> を実行して作ります。
        </p>
      </form>
    </main>
  );
}
