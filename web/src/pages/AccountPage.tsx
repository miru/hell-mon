// アカウントのページ: 自分のパスワード、API と MCP のトークン、ログインしている端末。
// 管理者には、ユーザーの管理も出す。

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";
import { get, send, type NewToken, type TokenInfo, type UserInfo } from "../api";
import { checkSession, markSignedOut, useMe, type Role } from "../auth";
import { Panel, State } from "../components/ui";
import { fmtMinute } from "../labels";
import { MAX_PASSWORD_CHARS, MIN_PASSWORD_CHARS, PASSWORD_HINT, passwordProblem } from "../password";

const ROLE_LABEL: Record<Role, string> = { admin: "管理者", viewer: "閲覧者" };
const when = (secs: number | null) => (secs === null ? "なし" : fmtMinute(secs * 1000));
const NAME_HINT = "英小文字、数字、- と _";

function useData<T>(key: string[], path: string, enabled = true) {
  return useQuery({ queryKey: key, queryFn: ({ signal }) => get<T>(path, {}, signal), enabled });
}

/** 押してから終わるまでボタンを止め、失敗はその場に出す */
function useAction() {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<string | null>(null);
  const run = async (fn: () => Promise<string | void>) => {
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const message = await fn();
      if (message) setDone(message);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  };
  return { busy, error, done, run, setError };
}

function Feedback({ error, done }: { error: string | null; done: string | null }) {
  if (error)
    return (
      <p className="form-error" role="alert">
        {error}
      </p>
    );
  if (done)
    return (
      <p className="form-done" role="status">
        {done}
      </p>
    );
  return null;
}

function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="field">
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="field-hint">{hint}</span>}
    </label>
  );
}

export function AccountPage() {
  const me = useMe();
  if (!me) {
    return (
      <main className="page account">
        <Panel title="アカウント">
          <p className="muted">
            ユーザーがまだいないので、認証なしで動いています (このマシンの中からだけ開けます)。ユーザーはサーバーで{" "}
            <code>hell-mon user add 名前</code> を実行して作ります。最初のユーザーは管理者になります。
          </p>
        </Panel>
      </main>
    );
  }
  return (
    <main className="page account">
      <header className="account-head">
        <h1>{me.name}</h1>
        <span className={`role role-${me.role}`}>{ROLE_LABEL[me.role]}</span>
      </header>
      <div className="cols cols-2">
        <Tokens />
        <div className="stack">
          <Password />
          <Sessions />
        </div>
      </div>
      {me.role === "admin" && <Users me={me.name} />}
    </main>
  );
}

// ---- 自分のトークン

function Tokens() {
  const client = useQueryClient();
  const q = useData<TokenInfo[]>(["account", "tokens"], "/account/tokens");
  const [name, setName] = useState("");
  const [made, setMade] = useState<NewToken | null>(null);
  const act = useAction();

  const add = (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    void act.run(async () => {
      setMade(await send<NewToken>("POST", "/account/tokens", { name: name.trim() }));
      setName("");
      await client.invalidateQueries({ queryKey: ["account"] });
    });
  };
  const remove = (t: TokenInfo) => {
    if (!window.confirm(`トークン「${t.name}」を消しますか。使っているところからは、もう読めなくなります。`)) return;
    void act.run(async () => {
      await send("DELETE", `/account/tokens/${t.id}`);
      if (made?.id === t.id) setMade(null);
      await client.invalidateQueries({ queryKey: ["account"] });
      return `「${t.name}」を消しました。`;
    });
  };

  return (
    <Panel title="API と MCP のトークン" note="スクリプトや AI のクライアントに渡す鍵。あなたと同じものを読めます">
      {made && <Reveal token={made} onClose={() => setMade(null)} />}
      <State loading={q.isPending} error={q.error} empty={false}>
        {q.data && q.data.length > 0 ? (
          <table className="grid-table">
            <thead>
              <tr>
                <th>名前</th>
                <th>作った日</th>
                <th>最後に使った日</th>
                <th aria-label="操作" />
              </tr>
            </thead>
            <tbody>
              {q.data.map((t) => (
                <tr key={t.id}>
                  <td className="mono">{t.name}</td>
                  <td>{when(t.created_at)}</td>
                  <td>{when(t.last_used_at)}</td>
                  <td className="row-actions">
                    <button type="button" className="btn btn-danger" disabled={act.busy} onClick={() => remove(t)}>
                      消す
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="muted">トークンはまだありません。</p>
        )}
      </State>
      <form className="inline-form" onSubmit={add}>
        <Field label="新しいトークンの名前" hint={`${NAME_HINT}。例: claude、script`}>
          <input
            className="input mono"
            value={name}
            onChange={(e) => setName(e.target.value)}
            pattern="[a-z0-9_\-]{1,64}"
            spellCheck={false}
            autoCapitalize="none"
          />
        </Field>
        <button type="submit" className="btn btn-primary" disabled={act.busy || !name.trim()}>
          作る
        </button>
      </form>
      <Feedback error={act.error} done={act.done} />
    </Panel>
  );
}

/** 作ったばかりのトークン。この 1 回しか見られない */
function Reveal({ token, onClose }: { token: NewToken; onClose: () => void }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(token.token);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div className="reveal" role="status">
      <p className="reveal-title">
        トークン「{token.name}」を作りました。この画面を閉じると二度と表示できないので、いま控えてください。
      </p>
      <div className="reveal-row">
        <code className="reveal-token" tabIndex={0}>
          {token.token}
        </code>
        <button type="button" className="btn" onClick={() => void copy()}>
          {copied ? "コピーしました" : "コピー"}
        </button>
        <button type="button" className="btn" onClick={onClose}>
          控えた
        </button>
      </div>
      <p className="field-hint">
        使い方: <code>Authorization: Bearer {"<トークン>"}</code> を付けて <code>/api/v1</code> や <code>/mcp</code>{" "}
        を呼びます。
      </p>
    </div>
  );
}

// ---- パスワード

function Password() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const act = useAction();

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (next !== again) {
      act.setError("新しいパスワードが 2 回で違います。");
      return;
    }
    void act.run(async () => {
      await send("PUT", "/account/password", { current, new: next });
      setCurrent("");
      setNext("");
      setAgain("");
      return "パスワードを変えました。ほかの端末はログアウトしました。";
    });
  };

  return (
    <Panel title="パスワード">
      <form className="stack-form" onSubmit={submit}>
        <div className="password-rules">
          <p className="password-rules-title">パスワードの決まり</p>
          <ul>
            <li>
              長さは {MIN_PASSWORD_CHARS}〜{MAX_PASSWORD_CHARS} 文字 (日本語や絵文字も 1 文字と数える)
            </li>
            <li>英字 (大文字・小文字)、数字、記号、空白、日本語などが使える。どれかを必ず混ぜる決まりは無い</li>
            <li>改行やタブなどの制御文字は使えない</li>
            <li>英数字と記号だけにしておくと、別の端末やキーボードからでも同じように打てる。長いほど推測されにくい</li>
          </ul>
        </div>
        <Field label="いまのパスワード">
          <input
            className="input"
            type="password"
            autoComplete="current-password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
        </Field>
        <Field label="新しいパスワード" hint={(next && passwordProblem(next)) || PASSWORD_HINT}>
          <input
            className="input"
            type="password"
            autoComplete="new-password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
          />
        </Field>
        <Field label="新しいパスワード (もう一度)">
          <input
            className="input"
            type="password"
            autoComplete="new-password"
            value={again}
            onChange={(e) => setAgain(e.target.value)}
          />
        </Field>
        <div>
          <button
            type="submit"
            className="btn btn-primary"
            disabled={act.busy || !current || passwordProblem(next) !== null || !again}
          >
            変える
          </button>
        </div>
        <Feedback error={act.error} done={act.done} />
      </form>
    </Panel>
  );
}

// ---- ログインしている端末

function Sessions() {
  const q = useData<UserInfo>(["account", "me"], "/account");
  const act = useAction();
  const endAll = () => {
    if (!window.confirm("この端末も含め、すべての端末からログアウトしますか。トークンはそのまま使えます。")) return;
    void act.run(async () => {
      await send("DELETE", "/account/sessions");
      markSignedOut();
    });
  };
  return (
    <Panel title="ログインしている端末">
      <State loading={q.isPending} error={q.error} empty={false}>
        <p className="muted">
          {q.data?.sessions ?? 0} 台 (この端末を含む)。最後のログインは {when(q.data?.last_login_at ?? null)}。
        </p>
      </State>
      <button type="button" className="btn" disabled={act.busy} onClick={endAll}>
        すべての端末からログアウト
      </button>
      <Feedback error={act.error} done={act.done} />
    </Panel>
  );
}

// ---- ユーザーの管理 (管理者だけ)

function Users({ me }: { me: string }) {
  const client = useQueryClient();
  const q = useData<UserInfo[]>(["users"], "/users");
  const [open, setOpen] = useState<string | null>(null);
  const act = useAction();
  const refresh = () => client.invalidateQueries({ queryKey: ["users"] });

  const patch = (u: UserInfo, body: Record<string, unknown>, message: string) =>
    void act.run(async () => {
      await send("PATCH", `/users/${encodeURIComponent(u.name)}`, body);
      await refresh();
      // 自分の役割を変えたら、画面の出し分けも変える
      if (u.name === me) await checkSession();
      return message;
    });

  const remove = (u: UserInfo) => {
    if (!window.confirm(`ユーザー「${u.name}」を消しますか。トークン ${u.tokens} 個も消えます。元には戻せません。`))
      return;
    void act.run(async () => {
      await send("DELETE", `/users/${encodeURIComponent(u.name)}`);
      await refresh();
      return `${u.name} を消しました。`;
    });
  };
  const logoutAll = (u: UserInfo) =>
    void act.run(async () => {
      await send("DELETE", `/users/${encodeURIComponent(u.name)}/sessions`);
      await refresh();
      return `${u.name} をすべての端末からログアウトさせました。`;
    });

  return (
    <Panel
      title="ユーザー"
      note="管理者はユーザーを作り、止め、消せます。閲覧者はデータを読み、自分のトークンを作れます"
      className="users-panel"
    >
      <State loading={q.isPending} error={q.error} empty={false}>
        <div className="table-wrap">
          <table className="grid-table">
            <thead>
              <tr>
                <th>ユーザー</th>
                <th>役割</th>
                <th>状態</th>
                <th className="num">トークン</th>
                <th className="num">端末</th>
                <th>最後のログイン</th>
                <th aria-label="操作" />
              </tr>
            </thead>
            <tbody>
              {(q.data ?? []).map((u) => (
                <UserRow
                  key={u.name}
                  user={u}
                  self={u.name === me}
                  busy={act.busy}
                  open={open === u.name}
                  onToggle={() => setOpen(open === u.name ? null : u.name)}
                  onRole={(role) => patch(u, { role }, `${u.name} を${ROLE_LABEL[role]}にしました。`)}
                  onDisable={(disabled) =>
                    patch(u, { disabled }, disabled ? `${u.name} を止めました。` : `${u.name} を戻しました。`)
                  }
                  onLogout={() => logoutAll(u)}
                  onRemove={() => remove(u)}
                />
              ))}
            </tbody>
          </table>
        </div>
      </State>
      <Feedback error={act.error} done={act.done} />
      <AddUser onAdded={refresh} />
    </Panel>
  );
}

function UserRow({
  user: u,
  self,
  busy,
  open,
  onToggle,
  onRole,
  onDisable,
  onLogout,
  onRemove,
}: {
  user: UserInfo;
  self: boolean;
  busy: boolean;
  open: boolean;
  onToggle: () => void;
  onRole: (role: Role) => void;
  onDisable: (disabled: boolean) => void;
  onLogout: () => void;
  onRemove: () => void;
}) {
  const status = [u.disabled ? "止めてある" : "使える", u.has_password ? null : "パスワードなし"]
    .filter(Boolean)
    .join("、");
  return (
    <>
      <tr className={u.disabled ? "is-disabled" : ""}>
        <td className="mono">
          {u.name}
          {self && <span className="muted"> (自分)</span>}
        </td>
        <td>
          <select
            className="input input-small"
            value={u.role}
            disabled={busy}
            onChange={(e) => onRole(e.target.value as Role)}
            aria-label={`${u.name} の役割`}
          >
            <option value="admin">{ROLE_LABEL.admin}</option>
            <option value="viewer">{ROLE_LABEL.viewer}</option>
          </select>
        </td>
        <td>{status}</td>
        <td className="num">
          <button type="button" className="link" onClick={onToggle} aria-expanded={open}>
            {u.tokens}
          </button>
        </td>
        <td className="num">{u.sessions}</td>
        <td>{when(u.last_login_at)}</td>
        <td className="row-actions">
          <button type="button" className="btn" onClick={onToggle} aria-expanded={open}>
            {open ? "閉じる" : "パスワードとトークン"}
          </button>
          <button type="button" className="btn" disabled={busy || u.sessions === 0} onClick={onLogout}>
            ログアウト
          </button>
          <button type="button" className="btn" disabled={busy} onClick={() => onDisable(!u.disabled)}>
            {u.disabled ? "戻す" : "止める"}
          </button>
          <button type="button" className="btn btn-danger" disabled={busy || self} onClick={onRemove}>
            消す
          </button>
        </td>
      </tr>
      {open && (
        <tr className="detail-row">
          <td colSpan={7}>
            <div className="detail user-detail">
              <ResetPassword name={u.name} />
              <UserTokens name={u.name} />
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

function UserTokens({ name }: { name: string }) {
  const client = useQueryClient();
  const q = useData<TokenInfo[]>(["users", name, "tokens"], `/users/${encodeURIComponent(name)}/tokens`);
  const act = useAction();
  const remove = (t: TokenInfo) => {
    if (!window.confirm(`${name} のトークン「${t.name}」を消しますか。`)) return;
    void act.run(async () => {
      await send("DELETE", `/users/${encodeURIComponent(name)}/tokens/${t.id}`);
      await client.invalidateQueries({ queryKey: ["users"] });
      await client.invalidateQueries({ queryKey: ["account"] });
    });
  };
  return (
    <div>
      <h3 className="detail-title">トークン</h3>
      <State
        loading={q.isPending}
        error={q.error}
        empty={(q.data ?? []).length === 0}
        emptyText={`${name} のトークンはありません`}
      >
        <table className="grid-table">
          <tbody>
            {(q.data ?? []).map((t) => (
              <tr key={t.id}>
                <td className="mono">{t.name}</td>
                <td>作った日 {when(t.created_at)}</td>
                <td>最後に使った日 {when(t.last_used_at)}</td>
                <td className="row-actions">
                  <button type="button" className="btn btn-danger" disabled={act.busy} onClick={() => remove(t)}>
                    消す
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </State>
      <Feedback error={act.error} done={null} />
    </div>
  );
}

function ResetPassword({ name }: { name: string }) {
  const client = useQueryClient();
  const [password, setPassword] = useState("");
  const act = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void act.run(async () => {
      await send("PATCH", `/users/${encodeURIComponent(name)}`, { password });
      setPassword("");
      await client.invalidateQueries({ queryKey: ["users"] });
      return `${name} のパスワードを決め直しました。${name} はすべての端末からログアウトしました。`;
    });
  };
  return (
    <form className="inline-form" onSubmit={submit}>
      <Field
        label={`${name} の新しいパスワード`}
        hint={`${((password && passwordProblem(password)) || PASSWORD_HINT).replace(/。$/, "")}。決め直すと、すべての端末からログアウトします`}
      >
        <input
          className="input"
          type="password"
          autoComplete="new-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      <button type="submit" className="btn" disabled={act.busy || passwordProblem(password) !== null}>
        決め直す
      </button>
      <Feedback error={act.error} done={act.done} />
    </form>
  );
}

function AddUser({ onAdded }: { onAdded: () => Promise<void> }) {
  const [name, setName] = useState("");
  const [role, setRole] = useState<Role>("viewer");
  const [password, setPassword] = useState("");
  const act = useAction();
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void act.run(async () => {
      await send("POST", "/users", { name: name.trim(), role, password });
      await onAdded();
      const message = `${name.trim()} (${ROLE_LABEL[role]}) を作りました。パスワードを本人に伝えてください。`;
      setName("");
      setPassword("");
      return message;
    });
  };
  return (
    <form className="inline-form add-user" onSubmit={submit}>
      <Field label="ユーザー名" hint={NAME_HINT}>
        <input
          className="input mono"
          value={name}
          onChange={(e) => setName(e.target.value)}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          pattern="[a-z0-9_\-]{1,64}"
        />
      </Field>
      <Field label="役割">
        <select className="input" value={role} onChange={(e) => setRole(e.target.value as Role)}>
          <option value="viewer">{ROLE_LABEL.viewer}</option>
          <option value="admin">{ROLE_LABEL.admin}</option>
        </select>
      </Field>
      <Field label="最初のパスワード" hint={(password && passwordProblem(password)) || PASSWORD_HINT}>
        <input
          className="input"
          type="password"
          autoComplete="new-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
      </Field>
      <button
        type="submit"
        className="btn btn-primary"
        disabled={act.busy || !name.trim() || passwordProblem(password) !== null}
      >
        ユーザーを作る
      </button>
      <Feedback error={act.error} done={act.done} />
    </form>
  );
}
