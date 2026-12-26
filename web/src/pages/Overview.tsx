import type { AggregateResult, Sources, Summary } from "../api";
import { AttackMap } from "../components/AttackMap";
import { EventTable } from "../components/EventTable";
import { Flow } from "../components/Flow";
import { Heatmap } from "../components/Heatmap";
import { LiveLane } from "../components/LiveLane";
import { Tiles } from "../components/Tiles";
import { TimeSeries } from "../components/TimeSeries";
import { TopList } from "../components/TopList";
import { A, Panel, State } from "../components/ui";
import { useApi, useScope, type Scope } from "../hooks";
import { fieldLabel, filterValue, fmtSpan, kindLabel, kindVar } from "../labels";
import { href, navigate, scope as scopeOf } from "../nav";
import { countryLabel, placeKey, usePlaces } from "../geo";
import { useGeoMap } from "./MapPage";
import { RepMark } from "../components/Rep";
import { useReputations } from "../reputation";
import { useHosts } from "../hosts";

/** 種類を絞ったときに並べる項目。多すぎると読めないので、役に立つものから 4 つまで */
const SKIP = new Set(["bytes", "request", "http_version", "referer", "key_fingerprint", "pwd", "tty", "mark", "icmp_type", "out_if", "in_if"]);

function rangeOnly(scope: Scope) {
  return { range: scope.params.range, from: scope.params.from, to: scope.params.to };
}

function Top({ scope, field, title, color }: { scope: Scope; field: string; title: string; color?: string }) {
  const q = useApi<AggregateResult>("/aggregate", { ...scope.range, ...scope.filters, group_by: field, limit: 9 });
  const rows = (q.data?.rows ?? []).filter((r) => r.keys[0] !== null).slice(0, 8);
  const places = usePlaces(field === "src_ip" ? rows.map((r) => String(r.keys[0])) : []);
  const reputation = useReputations(field === "src_ip" ? rows.map((r) => String(r.keys[0])) : []);
  return (
    <Panel title={title}>
      <State loading={q.isPending} error={q.error} empty={rows.length === 0} emptyText="当てはまるものはありません" height={120}>
        <TopList
          field={field}
          rows={rows}
          color={color}
          mark={field === "src_ip" ? (value) => <RepMark rep={reputation(String(value))} nested /> : undefined}
          note={field === "src_ip" ? (value) => countryLabel(places.get(String(value))) : undefined}
          to={(value) =>
            field === "src_ip"
              ? href(`/ip/${encodeURIComponent(String(value))}`, rangeOnly(scope))
              : href("/", { ...scope.params, [field]: filterValue(value) })
          }
        />
      </State>
    </Panel>
  );
}

/** ホストごとの件数の時系列。どのホストに何が来ているかを並べて比べる */
function HostSeries({ scope }: { scope: Scope }) {
  const q = useApi<AggregateResult>("/aggregate", { ...scope.range, ...scope.filters, group_by: "host", bucket: "auto" });
  return (
    <State loading={q.isPending} error={q.error} empty={(q.data?.rows.length ?? 0) === 0} height={200}>
      {q.data && <TimeSeries data={q.data} by="host" />}
    </State>
  );
}

export function Overview() {
  const scope = useScope();
  const all = { ...scope.range, ...scope.filters };
  const kind = scope.filters.kind;
  const by = kind ? "action" : "kind";

  const summary = useApi<Summary>("/summary", all);
  const series = useApi<AggregateResult>("/aggregate", { ...all, group_by: by, bucket: "auto" });
  // 曜日と時刻の傾向は 1 週間ぶん無いと読めないので、短い期間のときは直近 7 日で出す
  const week = scope.window.span < 7 * 86400;
  const heat = useApi<AggregateResult>("/aggregate", {
    ...(week ? { range: "7d" } : scope.range),
    ...scope.filters,
    bucket: 3600,
  });
  const flowOn = !kind || kind === "firewall";
  const flow = useApi<AggregateResult>(
    "/aggregate",
    { ...all, kind: "firewall", filter: "action:!accept AND action:!log", group_by: "src_ip,dst_port,action", limit: 5000 },
    flowOn,
  );
  const sources = useApi<Sources>("/sources", {});
  const fields = (sources.data?.parsers.find((p) => p.id === kind)?.fields ?? [])
    .filter((f) => !SKIP.has(f.name) && scope.filters[`attr.${f.name}`] === undefined)
    .slice(0, 4);

  // 組織のデータベースがあり、1 つに絞っていなければ、組織ごとの件数も出す
  const byOrg = Boolean(sources.data?.asn) && !scope.filters.org;

  const geo = useGeoMap(scope);
  // ホストが 2 つ以上あり、1 つに絞っていなければ、ホストごとの件数を出す
  const byHost = useHosts().multi && !scope.filters.host;
  const mapScope = scopeOf(scope.params);

  const span = scope.window.relative ? `直近 ${scope.window.label}` : `選んだ ${fmtSpan(scope.window.span)}`;

  return (
    <main className="page">
      <Panel title="いま届いているログ" note="点は 1 件のイベント。右端が今で、左へ流れて 3 分で消えます。点を押すと前後のログを開きます。" className="panel-lane">
        <LiveLane />
      </Panel>

      <State loading={summary.isPending} error={summary.error} empty={false} height={96}>
        {summary.data && <Tiles summary={summary.data} />}
      </State>

      <Panel
        title={`${span}の件数`}
        note="グラフを横になぞると、その範囲に期間を絞れます。"
        action={<A to={href("/events", scope.params)}>イベントを 1 件ずつ見る</A>}
      >
        <State loading={series.isPending} error={series.error} empty={(series.data?.rows.length ?? 0) === 0} height={260}>
          {series.data && <TimeSeries data={series.data} by={by} />}
        </State>
      </Panel>

      {geo.data?.available && geo.data.places.length > 0 && (
        <Panel
          title="攻撃元の地図"
          note="どこからどんな攻撃が来ているか。場所を押すと、その場所の内訳を開きます。"
          action={<A to={href("/map", mapScope)}>大きく見る</A>}
        >
          <AttackMap
            data={geo.data}
            compact
            className="map-compact"
            onSelect={(p) => navigate(href("/map", { ...mapScope, place: p ? placeKey(p) : undefined }))}
          />
        </Panel>
      )}

      {byHost && (
        <div className="cols cols-2">
          <Top scope={scope} field="host" title="ホストごとの件数" />
          <Panel title={`ホストごとの${span}の件数`}>
            <HostSeries scope={scope} />
          </Panel>
        </div>
      )}

      <div className={`cols ${byOrg ? "cols-even" : "cols-3"}`}>
        <Top scope={scope} field="src_ip" title="多い送信元" />
        {byOrg && <Top scope={scope} field="org" title="多い送信元の組織" />}
        <Top scope={scope} field="dst_port" title="狙われた宛先ポート" />
        <Panel title="曜日と時刻の傾向" note={week ? "直近 7 日で集計" : undefined}>
          <State loading={heat.isPending} error={heat.error} empty={(heat.data?.rows.length ?? 0) === 0} height={250}>
            {heat.data && <Heatmap data={heat.data} />}
          </State>
        </Panel>
      </div>

      {kind && fields.length > 0 && (
        <div className={`cols cols-${Math.min(4, fields.length)}`}>
          {fields.map((f) => (
            <Top
              key={f.name}
              scope={scope}
              field={`attr.${f.name}`}
              title={`${kindLabel(kind)}の${fieldLabel(`attr.${f.name}`)}`}
              color={kindVar(kind)}
            />
          ))}
        </div>
      )}

      <div className="cols cols-2">
        {flowOn && (
          <Panel title="遮断の流れ" note="送信元から宛先ポート、結果へ。帯の太さが件数です。">
            <State loading={flow.isPending} error={flow.error} empty={(flow.data?.rows.length ?? 0) === 0} emptyText="この期間にファイアウォールの遮断はありません" height={340}>
              {flow.data && <Flow data={flow.data} />}
            </State>
          </Panel>
        )}
        <Panel title="新しいイベント" action={<A to={href("/events", scope.params)}>すべて見る</A>}>
          <EventTable query={all} pageSize={8} more={false} range={rangeOnly(scope)} country="short" />
        </Panel>
      </div>
    </main>
  );
}
