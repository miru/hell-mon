// 手動の遮断と解除。押したときだけ、hell-mon がサーバーに SSH で命じる。
// 設定があり、画面にログインした管理者にだけ出す (useControlHosts)。確かめるのはサーバーの側で、
// ここで隠すのは、押せないものを見せないため。

import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { get, send, type Block, type ControlCheck, type Mechanism, type OrderResult } from "../api";
import { useControlHosts } from "../auth";
import { countryName, flag, networkLabel } from "../geo";
import { hostLabel } from "../hosts";
import { fmtDateTime } from "../labels";
import { Feedback, Field, useAction } from "./form";

export const MECHANISM_LABEL: Record<Mechanism, string> = {
  webscan: "Web の探査",
  portscan: "ポートの走査",
  scanblock: "過去に止めた相手一覧",
  geoblock: "国の一覧",
  manual: "手動",
};

const HOURS: [number, string][] = [
  [1, "1 時間"],
  [6, "6 時間"],
  [24, "24 時間"],
  [72, "3 日"],
  [168, "7 日"],
];

/** 命じた結果。効いていないもの、分からないものは、目立つように出す */
function Result({ result, multi }: { result: OrderResult; multi: boolean }) {
  const ok = result.state === "done" || result.state === "not_found";
  const until = result.expires_at && `（${fmtDateTime(result.expires_at)} まで）`;
  return (
    <>
      <p className={ok ? "form-done" : "form-error"} role={ok ? "status" : "alert"}>
        {multi && `${hostLabel(result.host)}: `}
        {result.message}
        {until}
      </p>
      {result.action !== "block" && result.covered.length > 0 && (
        <p className="form-error" role="alert">
          まだ止めているもの: {result.covered.map((m) => MECHANISM_LABEL[m]).join("、")}
          。同じ相手を含む範囲の遮断や、一覧による遮断が残っています。
        </p>
      )}
    </>
  );
}

/** 相手を確かめてから遮断する */
export function BlockForm({ target: initial = "" }: { target?: string }) {
  const hosts = useControlHosts();
  const client = useQueryClient();
  const [target, setTarget] = useState(initial);
  const [check, setCheck] = useState<ControlCheck | null>(null);
  const [host, setHost] = useState("");
  const [hours, setHours] = useState(24);
  const [note, setNote] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [results, setResults] = useState<OrderResult[]>([]);
  const act = useAction();

  const look = (text: string) =>
    act.run(async () => {
      setCheck(null);
      setResults([]);
      setConfirmed(false);
      const found = await get<ControlCheck>("/blocks/control", { target: text.trim() });
      setHours(found.default_hours);
      setCheck(found);
    });
  // 送信元のページから開いたときは、相手が決まっているので、すぐに確かめる
  const started = useRef(false);
  useEffect(() => {
    if (initial && !started.current) {
      started.current = true;
      void look(initial);
    }
  });

  const chosen = (check?.hosts ?? []).filter((h) => host === "" || h.host === host);
  const used = chosen.filter((h) => h.prior_use.length > 0);
  const multi = hosts.length > 1;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!check) {
      void look(target);
      return;
    }
    void act.run(async () => {
      const done: OrderResult[] = [];
      setResults([]);
      try {
        for (const h of chosen) {
          const body = { host: h.host, target: check.target, hours, note, confirmed };
          done.push(await send<OrderResult>("POST", "/blocks/control/block", body));
        }
      } finally {
        setResults(done);
        void client.invalidateQueries({ queryKey: ["/blocks"] });
      }
    });
  };

  const finished = results.length > 0;
  return (
    <form className="block-control" onSubmit={submit}>
      <div className="inline-form">
        <Field label="遮断する相手" hint="1 つのアドレスか、203.0.113.0/24（IPv6 は /64）">
          <input
            className="input mono"
            value={target}
            onChange={(e) => {
              setTarget(e.target.value);
              setCheck(null);
              setResults([]);
            }}
            autoComplete="off"
            spellCheck={false}
          />
        </Field>
        {!check && (
          <button type="submit" className="btn" disabled={act.busy || !target.trim()}>
            相手を確かめる
          </button>
        )}
      </div>
      {check && (
        <>
          <dl className="facts">
            <div>
              <dt>国</dt>
              <dd>
                {check.country_code || check.country
                  ? `${flag(check.country_code)} ${countryName(check.country_code, check.country)}`.trim()
                  : "分からない"}
              </dd>
            </div>
            <div>
              <dt>組織 (アドレスを配っているところ)</dt>
              <dd>{networkLabel(check.asn === null ? null : { asn: check.asn, org: check.org }) || "分からない"}</dd>
            </div>
            {check.hosts.flatMap((h) =>
              h.active.map((a) => (
                <div key={[h.host, a.mechanism, a.target].join("|")}>
                  <dt>いま効いている遮断{multi && `（${hostLabel(h.host)}）`}</dt>
                  <dd>
                    {MECHANISM_LABEL[a.mechanism]} {a.target}
                    {a.expires_at && `（${fmtDateTime(a.expires_at)} まで）`}
                  </dd>
                </div>
              )),
            )}
          </dl>
          {used.length > 0 ? (
            <div className="block-warning" role="alert">
              <p>
                <strong>前から正常に使えていた相手です。</strong>
                正規の利用者や、使っているサービスかもしれません。
              </p>
              <ul>
                {used.flatMap((h) =>
                  h.prior_use.map((u) => (
                    <li key={`${h.host}|${u.code}`}>
                      {multi && `${hostLabel(h.host)}: `}
                      {u.text}（{fmtDateTime(u.first_seen)} から {fmtDateTime(u.last_seen)}）
                    </li>
                  )),
                )}
              </ul>
              <label className="block-check">
                <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
                正規の利用者でないと確かめた
              </label>
            </div>
          ) : (
            <p className="panel-note">この 7 日に、この相手が正常に使えていた記録はありません。</p>
          )}
          <div className="inline-form">
            {multi && (
              <Field label="サーバー">
                <select className="input" value={host} onChange={(e) => setHost(e.target.value)}>
                  <option value="">すべて（{hosts.length} 台）</option>
                  {hosts.map((h) => (
                    <option key={h} value={h}>
                      {hostLabel(h)}
                    </option>
                  ))}
                </select>
              </Field>
            )}
            <Field label="長さ" hint="過ぎるとサーバーが自分で外します">
              <select className="input" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                {HOURS.filter(([h]) => h <= check.max_hours).map(([h, label]) => (
                  <option key={h} value={h}>
                    {label}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="なぜ遮断するか" hint="記録に残ります（200 文字まで）">
              <input className="input" value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} />
            </Field>
            <button
              type="submit"
              className="btn btn-danger"
              disabled={act.busy || finished || !note.trim() || (used.length > 0 && !confirmed)}
            >
              {act.busy ? "命じています…" : `${check.target} を遮断する`}
            </button>
          </div>
        </>
      )}
      {results.map((r) => (
        <Result key={r.host} result={r} multi={multi} />
      ))}
      <Feedback error={act.error} done={null} />
    </form>
  );
}

/** 遮断 1 件を外す。手動の遮断はそのまま外し、自動遮断は、しばらく遮断させない */
export function LiftForm({ block }: { block: Block }) {
  const hosts = useControlHosts();
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const [hours, setHours] = useState(24);
  const [note, setNote] = useState("");
  const [result, setResult] = useState<OrderResult | null>(null);
  const act = useAction();

  const manual = block.mechanism === "manual";
  const auto = block.mechanism === "webscan" || block.mechanism === "portscan";
  const lasting = block.status === "active" || block.status === "unknown";
  const { host } = block;
  if (host === null || !hosts.includes(host) || !(manual || auto) || !(lasting || result)) return null;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void act.run(async () => {
      const body = { host, target: block.target, note };
      const path = manual ? "/blocks/control/unblock" : "/blocks/control/release";
      setResult(await send<OrderResult>("POST", path, manual ? body : { ...body, hours }));
      void client.invalidateQueries({ queryKey: ["/blocks"] });
    });
  };
  if (result) return <Result result={result} multi={false} />;
  if (!open) {
    return (
      <button type="button" className="btn" onClick={() => setOpen(true)}>
        {manual ? "この遮断を外す" : "自動遮断から外す"}
      </button>
    );
  }
  return (
    <form className="block-control" onSubmit={submit}>
      <p className="panel-note">
        {manual
          ? `${block.target} の手動の遮断を外します。自動遮断や一覧による遮断は、そのまま残ります。`
          : `${block.target} を自動遮断から外し、下の長さのあいだは、また自動で遮断されても外し続けます。攻撃が続いていても遮断されなくなるので、誤検知だと確かめてから外してください。`}
      </p>
      <div className="inline-form">
        {!manual && (
          <Field label="外しておく長さ">
            <select className="input" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
              {HOURS.filter(([h]) => h <= 24).map(([h, label]) => (
                <option key={h} value={h}>
                  {label}
                </option>
              ))}
            </select>
          </Field>
        )}
        <Field label="メモ（省けます）">
          <input className="input" value={note} maxLength={200} onChange={(e) => setNote(e.target.value)} />
        </Field>
        <button type="submit" className="btn btn-danger" disabled={act.busy}>
          {act.busy ? "命じています…" : "外す"}
        </button>
        <button type="button" className="btn" disabled={act.busy} onClick={() => setOpen(false)}>
          やめる
        </button>
      </div>
      <Feedback error={act.error} done={null} />
    </form>
  );
}
