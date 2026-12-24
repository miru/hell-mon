import { logout, useAudit, useAuth, useMe } from "../auth";
import { fieldLabel, fmtMinute, valueLabel } from "../labels";
import { setLive, useLive } from "../live";
import { hostLabel, useHosts } from "../hosts";
import { filtersOf, href, navigate, PRESETS, rangeOf, scope, useLoc } from "../nav";
import { A } from "./ui";

/** 期間、絞り込み、ライブの切り替え。どのページでも同じ場所にある */
export function FilterBar() {
  const { path, params } = useLoc();
  const live = useLive();
  const auth = useAuth();
  const me = useMe();
  const audit = useAudit();
  const account = path === "/account";
  // 期間とログの絞り込みを使わないページ
  const plain = account || path === "/audit";
  const { hosts, multi } = useHosts();
  const filters = filtersOf(params);
  // ホストを選ぶ欄があるときは、ホストの絞り込みを札にしない
  if (multi) delete filters.host;
  const custom = params.from && params.to;
  const current = custom ? null : (params.range ?? "24h");
  const without = (...keys: string[]) => {
    const rest = { ...params };
    for (const key of keys) delete rest[key];
    return rest;
  };

  return (
    <div className="bar">
      <A to={href("/", {})} className="brand" title="概観に戻る">
        hell-mon
      </A>

      <nav className="pages" aria-label="ページ">
        <A to={href("/", scope(params))} className={`page-link ${path === "/" ? "is-on" : ""}`}>
          概観
        </A>
        <A to={href("/map", scope(params))} className={`page-link ${path === "/map" ? "is-on" : ""}`}>
          地図
        </A>
        <A
          to={href("/blocks", { ...rangeOf(params), host: params.host })}
          className={`page-link ${path === "/blocks" ? "is-on" : ""}`}
        >
          遮断
        </A>
        {audit && (
          <A to={href("/audit", scope(params))} className={`page-link ${path === "/audit" ? "is-on" : ""}`}>
            監査
          </A>
        )}
      </nav>

      {!plain && (
        <>
          <nav className="ranges" aria-label="期間">
            {PRESETS.map((p) => (
              <A
                key={p.id}
                to={href(path, { ...without("from", "to", "cursor"), range: p.id })}
                className={`range ${current === p.id ? "is-on" : ""}`}
                replace
              >
                {p.label}
              </A>
            ))}
            {custom && (
              <span className="chip">
                {fmtMinute(Number(params.from) * 1000)} から {fmtMinute(Number(params.to) * 1000)}
                <A to={href(path, without("from", "to"))} className="chip-x" title="期間の指定を外す">
                  ×
                </A>
              </span>
            )}
          </nav>

          {multi && (
            <label className="host-pick" title="見るホスト (サーバーや機器) を選ぶ">
              <span className="visually-hidden">ホスト</span>
              <select
                value={params.host ?? ""}
                onChange={(e) => navigate(href(path, { ...without("host", "cursor", "id"), host: e.target.value || undefined }))}
              >
                <option value="">すべてのホスト</option>
                {hosts.map((h) => (
                  <option key={h.host ?? ""} value={h.host ?? ""} disabled={h.host === null}>
                    {hostLabel(h.host)}
                  </option>
                ))}
                {params.host && !hosts.some((h) => h.host === params.host) && (
                  <option value={params.host}>{params.host}</option>
                )}
              </select>
            </label>
          )}

          <div className="chips">
            {Object.entries(filters).map(([key, value]) => (
              <span className="chip" key={key}>
                <span className="chip-key">{fieldLabel(key)}</span>
                {valueLabel(key, value)}
                <A to={href(path, without(key))} className="chip-x" title={`${fieldLabel(key)}の絞り込みを外す`}>
                  ×
                </A>
              </span>
            ))}
          </div>

          <button
            type="button"
            className={`live ${live.on ? "is-on" : ""}`}
            onClick={() => setLive(!live.on)}
            aria-pressed={live.on}
            title={live.on ? "新着の反映を止める" : "新着の反映を再開する"}
          >
            <span className={`live-lamp ${live.on && live.connected ? "is-beating" : ""}`} aria-hidden="true" />
            {live.on ? (live.connected ? "ライブ" : "接続しています") : "一時停止中"}
          </button>
        </>
      )}
      <A
        to={href("/account", scope(params))}
        className={`account-link ${account ? "is-on" : ""} ${plain ? "push-right" : ""}`}
        title="パスワード、トークン、ユーザーの管理"
      >
        {me ? me.name : "アカウント"}
      </A>
      {auth === "in" && (
        <button type="button" className="logout" onClick={() => void logout()}>
          ログアウト
        </button>
      )}
    </div>
  );
}
