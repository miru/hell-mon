import { Fragment, useEffect, useState, type ReactNode } from "react";
import { apiUrl, type Block, type BlockCause, type BlockPage } from "../api";
import { useControlHosts } from "../auth";
import { BlockForm, LiftForm, MECHANISM_LABEL } from "../components/BlockControl";
import { A, Panel, State } from "../components/ui";
import { RepMark } from "../components/Rep";
import { useApi, useScope } from "../hooks";
import { countryName, flag, networkLabel, portName } from "../geo";
import { hostLabel, useHosts } from "../hosts";
import { fmt, fmtDateTime, fmtSpan } from "../labels";
import { useLive } from "../live";
import { href, navigate } from "../nav";
import { useReputations } from "../reputation";

const PAGE = 100;

/** 仕組みの切り替え。先頭が既定 (期限のある自動遮断) */
const MECHANISMS: { id: string; label: string; of: Block["mechanism"][] }[] = [
  { id: "auto", label: "自動遮断", of: ["webscan", "portscan"] },
  { id: "webscan", label: "Web の探査", of: ["webscan"] },
  { id: "portscan", label: "ポートの走査", of: ["portscan"] },
  { id: "scanblock", label: "過去に止めた相手一覧", of: ["scanblock"] },
  { id: "geoblock", label: "国の一覧", of: ["geoblock"] },
  { id: "manual", label: "手動", of: ["manual"] },
  { id: "all", label: "すべて", of: ["webscan", "portscan", "scanblock", "geoblock", "manual"] },
];

const STATUS_LABEL: Record<Block["status"], string> = {
  active: "遮断中",
  expired: "期限切れ",
  lifted: "手動で解除",
  replaced: "登録し直し",
  listed: "一覧で遮断",
  failed: "効いていない",
  unknown: "未確認",
};

const SCOPES: [string, string][] = [
  ["address", "個別"],
  ["net", "/24・/64"],
  ["list", "一覧"],
];

/** 遮断の前に使えていた記録の、短い呼び名 */
const PRIOR_LABEL: Record<Block["prior_use"][number]["code"], string> = {
  login: "SSH でログインできていた",
  web: "前から使えていた",
  web_net: "同じ /24 が使えていた",
};

/** ルールによらない原因の呼び名。`reason.code` ごと */
const CAUSE_LABEL: Record<string, string> = {
  probe: "無いものを探す要求",
  trap: "無い機器やアプリのパスへの要求",
  bad: "壊れた要求",
  waf: "ModSecurity が止めた要求",
  attack: "ModSecurity が重大な攻撃として止めた要求",
  notfound: "存在しないパス (404) への要求",
  net: "同じ範囲から続いた遮断",
  portscan: "ポートの走査",
  portscan_net: "同じ範囲からのポートの走査",
  manual: "管理者が画面から命じた遮断",
};

/** 「個別」「/24」「一覧」 */
const scopeLabel = (b: Block) => (b.scope === "address" ? "個別" : b.scope === "net" ? `/${b.prefix}` : "一覧");

/** アドレスを配っている組織。範囲では、先頭のアドレスのもの */
const networkOf = (b: Block) => networkLabel(b.asn === null ? null : { asn: b.asn, org: b.org });

/** 理由のもとになった、いちばん具体的なもの 1 つ。ログの文字列なので、文字としてだけ出す */
function evidence(b: Block): string {
  const { rules, paths, ports, addresses } = b.reason;
  if (b.mechanism === "manual") return b.manual?.problem ?? b.manual?.note ?? "";
  if (b.drops) return `${b.drops.direction === "out" ? "このサーバーからの送信" : "受信"}を ${fmt(b.drops.count)} 件捨てた`;
  const rule = rules[0];
  if (rule) return [rule.rule_id, rule.msg, rule.uri].filter(Boolean).join(" ");
  if (paths.length > 0) return paths.join("、");
  if (ports.length > 0) return `ポート ${ports.join("、")}`;
  return addresses.join("、");
}

function Ends({ block, now }: { block: Block; now: number }) {
  if (block.status === "failed") return <span className="muted">なし</span>;
  if (!block.expires_at) return <span className="muted">期限なし</span>;
  const left = Math.floor(Date.parse(block.expires_at) / 1000) - now;
  return (
    <>
      <span className={block.ended_at ? "block-cancelled" : undefined}>{fmtDateTime(block.expires_at)}</span>
      {block.status === "active" && left > 0 && <span className="block-sub">あと {fmtSpan(left)}</span>}
    </>
  );
}

function Detail({ block, range }: { block: Block; range: Record<string, string> }) {
  const r = block.reason;
  const listed = block.scope === "list";
  const single = block.scope !== "net";
  const fields: [string, ReactNode][] = [
    ["対象", block.scope === "net" ? block.target : `${block.target}（${scopeLabel(block)}）`],
    ["組織 (アドレスを配っているところ)", networkOf(block)],
    ["サーバー", hostLabel(block.host)],
    ["仕組み", `${MECHANISM_LABEL[block.mechanism]}（${block.mechanism}）`],
    ["状態", STATUS_LABEL[block.status]],
    [
      "遮断した時刻",
      block.blocked_at
        ? `${fmtDateTime(block.blocked_at)}${block.blocked_at_estimated ? "（推定）" : ""}`
        : "ログからは分からない",
    ],
    ["解除の予定", block.expires_at ? fmtDateTime(block.expires_at) : block.status === "failed" ? "" : "期限なし"],
    [block.status === "replaced" ? "登録し直した時刻" : "手動で解除した時刻", block.ended_at ? fmtDateTime(block.ended_at) : ""],
    ["理由", r.text],
    ["遮断した人", block.manual?.by ?? ""],
    ["遮断のメモ", block.manual?.note ?? ""],
    ["サーバーの答え", block.manual?.problem ?? ""],
    ["解除した人", block.manual?.ended_by ?? ""],
    ["解除のメモ", block.manual?.ended_note ?? ""],
    ...block.prior_use.map((u): [string, ReactNode] => [
      "遮断の前の様子",
      `${u.text}（${fmtDateTime(u.first_seen)} から ${fmtDateTime(u.last_seen)}）`,
    ]),
    ["狙われたポート", r.ports.map((p) => (portName(p) ? `${p} (${portName(p)})` : String(p))).join("、")],
    ["もとになった送信元", r.addresses.join("、")],
    ["捨てた通信", block.drops ? `${fmt(block.drops.count)} 件（${block.drops.direction === "out" ? "送信" : "受信"}、ログに残ったぶん）` : ""],
    ["最初に捨てた時刻", block.drops ? fmtDateTime(block.drops.first_seen) : ""],
    ["最後に捨てた時刻", block.drops ? fmtDateTime(block.drops.last_seen) : ""],
  ];
  const at = block.blocked_at ? Math.floor(Date.parse(block.blocked_at) / 1000) : null;
  return (
    <div className="detail">
      <dl>
        {fields
          .filter(([, value]) => value !== "")
          .map(([name, value]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd>{value}</dd>
            </div>
          ))}
      </dl>
      {r.rules.length > 0 && (
        <>
          <p className="detail-label">遮断の前に当たった ModSecurity のルール</p>
          <pre className="raw">
            {r.rules.map((rule) => [rule.rule_id, rule.msg, rule.uri].filter(Boolean).join("  ")).join("\n")}
          </pre>
        </>
      )}
      {r.paths.length > 0 && (
        <>
          <p className="detail-label">遮断の前に要求されたパス（新しい順）</p>
          <pre className="raw">{r.paths.join("\n")}</pre>
        </>
      )}
      <p className="detail-links">
        {at !== null && block.event_id !== null && (
          <A to={href("/events", { from: String(at - 300), to: String(at + 300), id: String(block.event_id) })}>
            前後 5 分のログを見る
          </A>
        )}
        {single && <A to={href(`/ip/${encodeURIComponent(block.target)}`, range)}>この送信元を見る</A>}
        {listed && block.drops?.direction === "in" && (
          <A to={href("/events", { ...range, src_ip: block.target, "attr.rule": block.mechanism })}>捨てた通信を見る</A>
        )}
      </p>
      <LiftForm block={block} />
    </div>
  );
}

/** 使えていた相手を遮断した原因。ルールの説明とパスはログの文字列なので、文字としてだけ出す */
function Causes({ causes }: { causes: BlockCause[] }) {
  return (
    <Panel
      title="原因"
      note="使えていた相手の遮断を、WAF のルールとパスごとに数えたものです（新しい 200 件まで）。1 つの遮断に原因がいくつもあれば、それぞれに数えます。"
    >
      <div className="table-wrap">
        <table className="events blocks">
          <thead>
            <tr>
              <th>遮断</th>
              <th>ルール</th>
              <th>パス</th>
              <th>遮断した相手</th>
            </tr>
          </thead>
          <tbody>
            {causes.map((c) => (
              <tr key={[c.code, c.rule_id, c.path].join("|")} className="is-static">
                <td className="nowrap">{fmt(c.blocks)} 件</td>
                <td className="block-reason">
                  {c.rule_id ? `${c.rule_id} ${c.msg ?? ""}` : (CAUSE_LABEL[c.code] ?? "分からない")}
                </td>
                <td className="block-path">{c.path ?? ""}</td>
                <td>
                  {c.targets.join("、")}
                  {c.targets.length === 5 && c.blocks > 5 && " など"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Panel>
  );
}

/** 遮断された IP アドレスの検索 */
export function BlocksPage() {
  const scope = useScope();
  const { now } = useLive();
  const { params } = scope;
  const mechanism = params.mechanism ?? "auto";
  const limit = Math.min(1000, Math.max(PAGE, Number(params.show) || PAGE));
  const query = {
    ...scope.range,
    host: params.host,
    ip: params.ip,
    mechanism,
    scope: params.scope,
    status: params.status,
    country: params.country,
    prior_use: params.prior_use,
  };
  const q = useApi<BlockPage>("/blocks", { ...query, limit });
  const blocks = q.data?.blocks ?? [];
  const multi = useHosts().multi && !params.host;
  const reputation = useReputations(blocks.map((b) => (b.scope === "net" ? null : b.target)));
  const [open, setOpen] = useState<string | null>(null);
  const [ip, setIp] = useState(params.ip ?? "");
  useEffect(() => setIp(params.ip ?? ""), [params.ip]);

  const link = (change: Record<string, string | undefined>) =>
    href("/blocks", { ...params, show: undefined, ...change });
  const count = (of: Block["mechanism"][]) =>
    (q.data?.counts ?? []).filter((c) => of.includes(c.mechanism)).reduce((sum, c) => sum + c.count, 0);
  const narrowed = Boolean(params.ip || params.scope || params.status || params.country || params.prior_use);
  const hours = q.data?.hours;
  const canBlock = useControlHosts().length > 0;

  return (
    <main className="page">
      <header className="subject">
        <p className="crumb">
          <A to={href("/", { ...scope.range, host: params.host })}>概観</A> / 遮断
        </p>
        <h1>遮断された IP</h1>
      </header>

      <Panel
        title="検索"
        note="アドレスで探すと、それを含む /24 や /64 の遮断も見つかります。"
        action={
          <a href={apiUrl("/blocks", query)} target="_blank" rel="noreferrer">
            同じ条件を API で開く
          </a>
        }
      >
        <form
          className="block-form"
          role="search"
          onSubmit={(e) => {
            e.preventDefault();
            navigate(link({ ip: ip.trim() || undefined }));
          }}
        >
          <label className="field block-ip">
            <span className="field-label">IP アドレス</span>
            <input
              className="input"
              type="search"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              placeholder="203.0.113.5、203.0.113.0/24、203.0.113."
              autoComplete="off"
              spellCheck={false}
            />
          </label>
          <label className="field">
            <span className="field-label">範囲</span>
            <select
              className="input"
              value={params.scope ?? ""}
              onChange={(e) => navigate(link({ scope: e.target.value || undefined }))}
            >
              <option value="">すべて</option>
              {SCOPES.map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span className="field-label">状態</span>
            <select
              className="input"
              value={params.status ?? ""}
              onChange={(e) => navigate(link({ status: e.target.value || undefined }))}
            >
              <option value="">すべて</option>
              {Object.entries(STATUS_LABEL).map(([id, label]) => (
                <option key={id} value={id}>
                  {label}
                </option>
              ))}
            </select>
          </label>
          <label className="block-check">
            <input
              type="checkbox"
              checked={params.prior_use === "true"}
              onChange={(e) => navigate(link({ prior_use: e.target.checked ? "true" : undefined }))}
            />
            誤検知かもしれないもの
          </label>
          <button type="submit" className="btn btn-primary">
            検索
          </button>
          {narrowed && (
            <A
              to={link({ ip: undefined, scope: undefined, status: undefined, country: undefined, prior_use: undefined })}
              className="block-clear"
            >
              条件を外す
            </A>
          )}
        </form>
        <nav className="block-tabs" aria-label="遮断の仕組み">
          {MECHANISMS.map((m) => (
            <A
              key={m.id}
              to={link({ mechanism: m.id === "auto" ? undefined : m.id })}
              className={`range ${mechanism === m.id ? "is-on" : ""}`}
            >
              {m.label} {q.data && <span className="block-count">{fmt(count(m.of))}</span>}
            </A>
          ))}
        </nav>
        {params.prior_use === "true" && (
          <p className="panel-note block-note">
            遮断の前の 7 日に正常に使えていた相手だけを出しています（要求が 10 件以上成功し、失敗より多く、1
            時間以上前から来ていたか、SSH でログインできていたもの）。目安なので、攻撃でないとは限りません。相手と原因を確かめてください。
          </p>
        )}
      </Panel>

      {canBlock && (
        <Panel
          title="手動で遮断する"
          note="サーバーに入ってくる通信だけを止めます。効いたかどうかは、サーバーの答えをここに出します。"
          action={mechanism !== "manual" && <A to={link({ mechanism: "manual" })}>手動の遮断を見る</A>}
        >
          <BlockForm />
        </Panel>
      )}

      {q.data?.causes && q.data.causes.length > 0 && <Causes causes={q.data.causes} />}

      <Panel
        title={q.data ? `${fmt(q.data.total)} 件` : "遮断"}
        note="この期間に遮断されたもの（一覧による遮断は、通信を捨てたもの）を新しい順に。行を押すと詳しく出ます。"
      >
        <State
          loading={q.isPending}
          error={q.error}
          empty={blocks.length === 0}
          emptyText="この期間と条件に当てはまる遮断はありません。上の期間を広げるか、仕組みを「すべて」にしてみてください"
        >
          <div className="table-wrap">
            <table className="events blocks">
              <thead>
                <tr>
                  <th>状態</th>
                  <th>対象</th>
                  <th>範囲</th>
                  {multi && <th>ホスト</th>}
                  <th>国</th>
                  <th>遮断日時</th>
                  <th>解除予定</th>
                  <th>理由</th>
                </tr>
              </thead>
              <tbody>
                {blocks.map((b) => {
                  const key = [b.host, b.mechanism, b.target, b.event_id ?? b.blocked_at ?? b.drops?.direction].join("|");
                  const detail = evidence(b);
                  return (
                    <Fragment key={key}>
                      <tr className={open === key ? "is-open" : ""} onClick={() => setOpen(open === key ? null : key)}>
                        <td className="nowrap">
                          <span className={`block-status block-${b.status}`}>{STATUS_LABEL[b.status]}</span>
                        </td>
                        <td className="nowrap">
                          <RepMark rep={b.scope === "net" ? null : reputation(b.target)} />
                          <button type="button" className="row-toggle" aria-expanded={open === key}>
                            {b.target}
                          </button>
                        </td>
                        <td className="nowrap">{scopeLabel(b)}</td>
                        {multi && <td className="nowrap">{hostLabel(b.host)}</td>}
                        <td className="nowrap">
                          {b.country_code || b.country
                            ? `${flag(b.country_code)} ${countryName(b.country_code, b.country)}`.trim()
                            : ""}
                          {b.org && (
                            <span className="block-sub block-org" title={networkOf(b)}>
                              {b.org}
                            </span>
                          )}
                        </td>
                        <td className="nowrap">
                          {b.blocked_at ? (
                            <>
                              {fmtDateTime(b.blocked_at)}
                              {b.blocked_at_estimated && <span className="block-sub">推定</span>}
                            </>
                          ) : (
                            <span className="muted">
                              不明
                              {b.drops && <span className="block-sub">最後に捨てた {fmtDateTime(b.drops.last_seen)}</span>}
                            </span>
                          )}
                        </td>
                        <td className="nowrap">
                          <Ends block={b} now={now} />
                          {b.ended_at && (
                            <span className="block-sub">
                              {fmtDateTime(b.ended_at)} に{b.status === "replaced" ? "登録し直し" : "解除"}
                            </span>
                          )}
                        </td>
                        <td className="block-reason">
                          {b.prior_use.map((u) => (
                            <span key={u.code} className="block-status block-prior">
                              {PRIOR_LABEL[u.code]}
                            </span>
                          ))}
                          {b.reason.text}
                          {detail && <span className="block-sub">{detail}</span>}
                        </td>
                      </tr>
                      {open === key && (
                        <tr className="detail-row">
                          <td colSpan={multi ? 8 : 7}>
                            <Detail block={b} range={scope.range} />
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
          {q.data && q.data.next_offset !== null && limit < 1000 && (
            <button
              type="button"
              className="more"
              onClick={() => navigate(link({ show: String(Math.min(1000, limit + PAGE * 2)) }), true)}
            >
              さらに読む
            </button>
          )}
          {q.data && q.data.next_offset !== null && limit >= 1000 && (
            <p className="state">新しい 1,000 件までを出しています。期間か条件を絞ってください</p>
          )}
        </State>
        <p className="panel-note block-note">
          ログからの推定で、サーバーの nftables の今の中身は見ていません。解除予定は遮断した時刻に
          {hours && hours.webscan === hours.portscan
            ? ` ${hours.webscan} 時間`
            : hours
              ? `、Web の探査は ${hours.webscan} 時間、ポートの走査は ${hours.portscan} 時間`
              : "遮断の長さ"}
          を足したものです。サーバーの再起動などで消えたポートの走査の登録と、sudo を通さない解除は分かりません。手動の遮断は、この画面から命じた記録と、サーバーの答えです。
        </p>
      </Panel>
    </main>
  );
}
