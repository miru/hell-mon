import type { AggregateResult, IpProfile } from "../api";
import { EventTable } from "../components/EventTable";
import { TimeSeries } from "../components/TimeSeries";
import { TopList } from "../components/TopList";
import { useControlHosts } from "../auth";
import { BlockForm } from "../components/BlockControl";
import { A, Dot, Panel, State } from "../components/ui";
import { useApi, useScope, type Scope } from "../hooks";
import { actionLabel, filterValue, fmt, fmtDateTime, kindLabel, kindVar } from "../labels";
import { href } from "../nav";
import { flag, networkLabel, placeName, type GeoLookup } from "../geo";
import { RepChip } from "../components/Rep";
import { remember, type IpReputation } from "../reputation";
import { useEffect, useState } from "react";

function List({ scope, ip, field, kind, title }: { scope: Scope; ip: string; field: string; kind?: string; title: string }) {
  const q = useApi<AggregateResult>("/aggregate", { ...scope.range, src_ip: ip, kind, group_by: field, limit: 9 });
  const rows = (q.data?.rows ?? []).filter((r) => r.keys[0] !== null).slice(0, 8);
  if (!q.isPending && !q.error && rows.length === 0) return null;
  return (
    <Panel title={title}>
      <State loading={q.isPending} error={q.error} empty={false} height={120}>
        <TopList
          field={field}
          rows={rows}
          color={kind ? kindVar(kind) : undefined}
          to={(value) => href("/events", { ...scope.range, src_ip: ip, kind, [field]: filterValue(value) })}
        />
      </State>
    </Panel>
  );
}

/** 1 つの送信元アドレスの横顔 */
export function IpPage({ ip }: { ip: string }) {
  const scope = useScope();
  const profile = useApi<IpProfile>(`/entities/ip/${encodeURIComponent(ip)}`, scope.range);
  const series = useApi<AggregateResult>("/aggregate", { ...scope.range, src_ip: ip, group_by: "kind", bucket: "auto" });
  const geo = useApi<GeoLookup>("/geo/lookup", { ips: ip });
  const place = geo.data?.places[ip] ?? null;
  const network = geo.data?.networks[ip] ?? null;
  // 覚えていなければ、ここで VirusTotal に問い合わせる (一覧は覚えているものだけを出す)
  const rep = useApi<IpReputation | null>(`/entities/ip/${encodeURIComponent(ip)}/reputation`, {});
  const reputation = rep.data ?? null;
  useEffect(() => {
    if (rep.data !== undefined) remember(ip, rep.data);
  }, [ip, rep.data]);
  const p = profile.data;
  const canBlock = useControlHosts().length > 0;
  const [blocking, setBlocking] = useState(false);
  useEffect(() => setBlocking(false), [ip]);

  return (
    <main className="page">
      <header className="subject">
        <p className="crumb">
          <A to={href("/", scope.params)}>概観</A> / 送信元
        </p>
        <h1>{ip}</h1>
        <State loading={profile.isPending} error={profile.error} empty={false}>
          {p && (
            <dl className="facts">
              <div>
                <dt>この期間の件数</dt>
                <dd>{fmt(p.total)}</dd>
              </div>
              {place && (
                <div>
                  <dt>場所 (アドレスからの推定)</dt>
                  <dd>
                    {flag(place.country_code)} {placeName(place)}
                  </dd>
                </div>
              )}
              {network && (
                <div>
                  <dt>組織 (アドレスを配っているところ)</dt>
                  <dd>
                    <A
                      to={href("/", { ...scope.range, ...(network.org ? { org: network.org } : { asn: String(network.asn) }) })}
                      title="同じ組織のアドレスから来たものを見る"
                    >
                      {networkLabel(network)}
                    </A>
                  </dd>
                </div>
              )}
              {reputation && (
                <div>
                  <dt>評判 (VirusTotal)</dt>
                  <dd className="rep-fact">
                    <RepChip rep={reputation} />
                    <a href={reputation.link} target="_blank" rel="noopener noreferrer">
                      VirusTotal で見る ↗
                    </a>
                  </dd>
                </div>
              )}
              <div>
                <dt>初めて見た時刻</dt>
                <dd>{p.first_seen ? fmtDateTime(p.first_seen) : "記録なし"}</dd>
              </div>
              <div>
                <dt>最後に見た時刻</dt>
                <dd>{p.last_seen ? fmtDateTime(p.last_seen) : "記録なし"}</dd>
              </div>
              {p.groups.map((g) => (
                <div key={g.keys.join("/")}>
                  <dt>
                    <Dot color={kindVar(String(g.keys[0]))} />
                    {kindLabel(String(g.keys[0]))} {actionLabel(g.keys[1] === null ? null : String(g.keys[1]))}
                  </dt>
                  <dd>{fmt(g.value)}</dd>
                </div>
              ))}
            </dl>
          )}
        </State>
        <p className="detail-links">
          <A to={href("/blocks", { ...scope.range, ip, mechanism: "all" })}>この送信元の遮断を調べる</A>
          {canBlock && !blocking && (
            <button type="button" className="btn btn-danger" onClick={() => setBlocking(true)}>
              この送信元を遮断する
            </button>
          )}
        </p>
      </header>

      {canBlock && blocking && (
        <Panel
          title="手動で遮断する"
          note="サーバーに入ってくる通信だけを止めます。効いたかどうかは、サーバーの答えをここに出します。"
          action={
            <button type="button" className="btn" onClick={() => setBlocking(false)}>
              閉じる
            </button>
          }
        >
          <BlockForm key={ip} target={ip} />
        </Panel>
      )}

      <Panel title="この送信元の件数" note="グラフを横になぞると、その範囲に期間を絞れます。">
        <State loading={series.isPending} error={series.error} empty={(series.data?.rows.length ?? 0) === 0} height={220}>
          {series.data && <TimeSeries data={series.data} by="kind" height={220} />}
        </State>
      </Panel>

      <div className="cols cols-3">
        <List scope={scope} ip={ip} field="dst_port" title="触った宛先ポート" />
        <List scope={scope} ip={ip} field="attr.user" kind="sshd" title="SSH で試したユーザー名" />
        <List scope={scope} ip={ip} field="attr.path" kind="nginx_access" title="nginx で要求したパス" />
        <List scope={scope} ip={ip} field="attr.path" kind="apache_access" title="Apache で要求したパス" />
        <List scope={scope} ip={ip} field="attr.msg" kind="modsecurity" title="WAF が当たったルール" />
      </div>

      <Panel title="この送信元のイベント" action={<A to={href("/events", { ...scope.range, src_ip: ip })}>絞り込んで見る</A>}>
        <EventTable query={{ ...scope.range, src_ip: ip }} pageSize={50} range={scope.range} country="none" />
      </Panel>
    </main>
  );
}
