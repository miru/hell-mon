import type { AuditFindings, AuditHost, AuditReport, AuditSeverity, Finding } from "../api";
import { useAudit } from "../auth";
import { Report } from "../components/Report";
import { A, Panel, State } from "../components/ui";
import { useApi } from "../hooks";
import { fmt, fmtDateTime } from "../labels";
import { href, navigate, scope, useLoc } from "../nav";

const SEVERITY_LABEL: Record<AuditSeverity, string> = { critical: "重大", warning: "警告", info: "情報" };
const STATE_LABEL: Record<AuditHost["state"], string> = { critical: "重大", warning: "警告", ok: "問題なし" };

/** 重さの切り替え。先頭が既定 */
const LEVELS: { id: string; label: string; of: AuditSeverity[] }[] = [
  { id: "warning", label: "警告以上", of: ["critical", "warning"] },
  { id: "critical", label: "重大", of: ["critical"] },
  { id: "all", label: "すべて", of: ["critical", "warning", "info"] },
];

/** 1 つの問題。文は監査されるサーバーから来たものを含むので、文字としてだけ出す */
function Row({ finding: f }: { finding: Finding }) {
  return (
    <tr className="is-static">
      <td className="nowrap">
        <span className={`block-status audit-${f.severity}`}>{SEVERITY_LABEL[f.severity]}</span>
      </td>
      <td className="nowrap">{f.module}</td>
      <td className="audit-message">
        {f.change === "new" && <span className="block-status audit-new">新しい</span>}
        {f.message}
        {f.acknowledged && (
          <span className="block-sub">
            受け入れている問題（もとは{SEVERITY_LABEL[f.acknowledged.severity]}、{f.acknowledged.until} まで）:{" "}
            {f.acknowledged.reason}
          </span>
        )}
      </td>
      <td className="block-path">{f.subject}</td>
    </tr>
  );
}

function Table({ findings }: { findings: Finding[] }) {
  return (
    <div className="table-wrap">
      <table className="events blocks audit-table">
        <thead>
          <tr>
            <th>重さ</th>
            <th>項目</th>
            <th>内容</th>
            <th>対象</th>
          </tr>
        </thead>
        <tbody>
          {findings.map((f) => (
            <Row key={f.id} finding={f} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function Host({ host, shows }: { host: AuditHost; shows: (f: Finding) => boolean }) {
  const findings = host.findings.filter(shows);
  return (
    <Panel
      title={host.name}
      note={[
        host.os,
        host.last_report ? `最後の報告 ${fmtDateTime(host.last_report)}` : "報告が届いていない",
        host.cve_checked_at && `脆弱性の照合 ${fmtDateTime(host.cve_checked_at)}`,
      ]
        .filter(Boolean)
        .join("、")}
      action={<span className={`block-status audit-${host.state}`}>{STATE_LABEL[host.state]}</span>}
    >
      {findings.length > 0 ? (
        <Table findings={findings} />
      ) : (
        <p className="state">
          {host.findings.length > 0
            ? `この条件に当てはまる問題はありません（ほかに ${fmt(host.findings.length)} 件）`
            : "問題は見つかっていません"}
        </p>
      )}
      {host.resolved.length > 0 && (
        <details className="audit-resolved">
          <summary>前の日から無くなった問題 {fmt(host.resolved.length)} 件</summary>
          <Table findings={host.resolved} />
        </details>
      )}
    </Panel>
  );
}

/** AI が書いた見立て。見つかった問題の一覧とは別のもので、意見だと分かるように出す */
function Opinion({ date }: { date: string | undefined }) {
  const q = useApi<AuditReport | null>("/audit/report", { date }, true, 5 * 60_000);
  const data = q.data;
  return (
    <State loading={q.isPending} error={q.error} empty={!data} emptyText="設定の [audit] に out がありません">
      {data?.message && <p className="state">{data.message}</p>}
      {data && data.opinion.length > 0 && (
        <Panel title="AI の見立て" note="AI が書いた意見で、推測を含みます。本文の時刻は UTC です。">
          <Report blocks={data.opinion} />
        </Panel>
      )}
      {data && data.rest.length > 0 && (
        <Panel title="レポートのほかの部分" note="決まった規則での判定の結果です。">
          <details className="audit-resolved">
            <summary>全体の表、共通する問題、サーバーごとの問題と推移を開く</summary>
            <Report blocks={data.rest} />
          </details>
        </Panel>
      )}
    </State>
  );
}

/** 毎日の監査 (hell-audit) の結果。管理者と、設定の [audit] readers のユーザーだけが読める */
export function AuditPage() {
  const { params } = useLoc();
  const allowed = useAudit();
  const q = useApi<AuditFindings | null>("/audit/findings", { date: params.date }, allowed, 5 * 60_000);
  const data = q.data;
  const level = LEVELS.find((l) => l.id === params.level) ?? LEVELS[0]!;
  const onlyNew = params.new === "true";
  const opinion = params.view === "opinion";
  const passes = (f: Finding) => !onlyNew || f.change === "new";
  const all = data?.hosts ?? [];
  const hosts = all.filter((h) => !params.server || h.name === params.server);
  const link = (change: Record<string, string | undefined>) => href("/audit", { ...params, ...change });

  return (
    <main className="page">
      <header className="subject">
        <p className="crumb">
          <A to={href("/", scope(params))}>概観</A> / 監査
        </p>
        <h1>毎日の監査の結果</h1>
      </header>

      {!allowed ? (
        <p className="state">監査の結果は、設定の [audit] に out を書いたときに、管理者と、readers に書いたユーザーだけが読めます。</p>
      ) : (
        <State loading={q.isPending} error={q.error} empty={!data} emptyText="設定の [audit] に out がありません">
          <nav className="block-tabs" aria-label="見るもの">
            <A to={link({ view: undefined })} className={`range ${opinion ? "" : "is-on"}`}>
              見つかった問題
            </A>
            <A to={link({ view: "opinion" })} className={`range ${opinion ? "is-on" : ""}`}>
              AI の見立て
            </A>
          </nav>
          <Panel
            title={opinion ? "日付" : "絞り込み"}
            note={
              data?.generated_at
                ? `${fmtDateTime(data.generated_at)} に作られた結果です。日付は UTC なので、日本の朝の監査は前の日になります。`
                : undefined
            }
          >
            <div className="block-form">
              {data?.date && (
                <label className="field">
                  <span className="field-label">日付（UTC）</span>
                  <select
                    className="input"
                    value={data.date}
                    onChange={(e) =>
                      navigate(link({ date: e.target.value === data.dates[0] ? undefined : e.target.value }))
                    }
                  >
                    {data.dates.map((d) => (
                      <option key={d}>{d}</option>
                    ))}
                  </select>
                </label>
              )}
              {!opinion && (all.length > 1 || params.server) && (
                <label className="field">
                  <span className="field-label">サーバー</span>
                  <select
                    className="input"
                    value={params.server ?? ""}
                    onChange={(e) => navigate(link({ server: e.target.value || undefined }))}
                  >
                    <option value="">すべて</option>
                    {all.map((h) => (
                      <option key={h.name}>{h.name}</option>
                    ))}
                    {params.server && !all.some((h) => h.name === params.server) && <option>{params.server}</option>}
                  </select>
                </label>
              )}
              {!opinion && (
                <label className="block-check">
                  <input
                    type="checkbox"
                    checked={onlyNew}
                    onChange={(e) => navigate(link({ new: e.target.checked ? "true" : undefined }))}
                  />
                  新しい問題だけ
                </label>
              )}
            </div>
            {!opinion && (
              <nav className="block-tabs" aria-label="重さ">
                {LEVELS.map((l) => (
                  <A
                    key={l.id}
                    to={link({ level: l === LEVELS[0] ? undefined : l.id })}
                    className={`range ${level === l ? "is-on" : ""}`}
                  >
                    {l.label}{" "}
                    <span className="block-count">
                      {fmt(
                        hosts.reduce(
                          (sum, h) => sum + h.findings.filter((f) => l.of.includes(f.severity) && passes(f)).length,
                          0,
                        ),
                      )}
                    </span>
                  </A>
                ))}
              </nav>
            )}
          </Panel>

          {opinion && <Opinion date={params.date} />}
          {!opinion && data?.message && (
            <p className="notice audit-notice" role="alert">
              {data.message}
            </p>
          )}
          {!opinion && !data?.message && hosts.length === 0 && (
            <p className="state">この日の結果に、サーバーがありません</p>
          )}
          {!opinion &&
            hosts.map((h) => (
              <Host key={h.name} host={h} shows={(f) => level.of.includes(f.severity) && passes(f)} />
            ))}
        </State>
      )}
    </main>
  );
}
