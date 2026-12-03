import { useCallback, useMemo, useState } from "react";
import type { AggregateResult } from "../api";
import { AttackMap, type LiveHit } from "../components/AttackMap";
import { A, Dot, Panel, State } from "../components/ui";
import { ATTACK_FILTER, countryName, flag, placeKey, placeName, portName, type GeoMap, type MapCountry, type MapGroup, type MapPlace } from "../geo";
import { useApi, useScope, type Scope } from "../hooks";
import { actionLabel, attackLabel, fmt, fmtSpan, fmtTime, kindLabel, kindVar } from "../labels";
import { href, navigate } from "../nav";
import { Rep } from "../components/Rep";

/** 地図のデータ。期間と絞り込みは、ほかのページと同じものを使う */
export function useGeoMap(scope: Scope) {
  return useApi<GeoMap>("/geo/map", { ...scope.range, ...scope.filters, filter: ATTACK_FILTER, limit: 400 });
}

function byKind(groups: MapGroup[], hidden: ReadonlySet<string>) {
  const sums = new Map<string, number>();
  for (const g of groups) if (!hidden.has(g.kind)) sums.set(g.kind, (sums.get(g.kind) ?? 0) + g.count);
  return [...sums.entries()].map(([kind, count]) => ({ kind, count })).sort((a, b) => b.count - a.count);
}

/** GeoIP のデータベースが無いときの案内 */
export function GeoSetup() {
  return (
    <div className="state map-setup">
      <p>
        <strong>GeoIP のデータベースがまだ入っていません。</strong>
      </p>
      <p>
        送信元のアドレスから国と都市を引くためのファイルです。<code>tools/fetch-geoip.sh</code> で取ってきて、
        設定ファイルの <code>[geoip]</code> に場所を書くと、ここに地図が出ます。くわしくは README の「地図」にあります。
      </p>
    </div>
  );
}

function Breakdown({ groups }: { groups: MapGroup[] }) {
  return (
    <dl className="facts map-facts">
      {groups.map((g) => (
        <div key={`${g.kind}/${g.action}`}>
          <dt>
            <Dot color={kindVar(g.kind)} />
            {kindLabel(g.kind)} {actionLabel(g.action)}
          </dt>
          <dd>{fmt(g.count)}</dd>
        </div>
      ))}
    </dl>
  );
}

function PlaceDetail({ place, scope }: { place: MapPlace; scope: Scope }) {
  const ips = place.top_ips.map((t) => t.ip);
  const ports = useApi<AggregateResult>("/aggregate", {
    ...scope.range,
    filter: ips.map((ip) => `src_ip:"${ip}"`).join(" OR "),
    group_by: "dst_port",
    limit: 7,
  });
  const rows = (ports.data?.rows ?? []).filter((r) => r.keys[0] !== null).slice(0, 6);
  const range = { range: scope.params.range, from: scope.params.from, to: scope.params.to };
  return (
    <>
      <Breakdown groups={place.groups} />
      <div className="cols cols-2 map-detail-cols">
        <div>
          <h3>件数の多い送信元</h3>
          <ol className="map-list">
            {place.top_ips.map((t) => (
              <li key={t.ip}>
                <span>
                  <Rep ip={t.ip} />
                  <A to={href(`/ip/${encodeURIComponent(t.ip)}`, range)}>{t.ip}</A>
                </span>
                <b>{fmt(t.count)}</b>
              </li>
            ))}
          </ol>
          {place.src_ips > place.top_ips.length && <p className="muted map-more">ほか {fmt(place.src_ips - place.top_ips.length)} アドレス</p>}
        </div>
        <div>
          <h3>この送信元が狙ったポート</h3>
          <State loading={ports.isPending} error={ports.error} empty={rows.length === 0} emptyText="ポートのある記録はありません">
            <ol className="map-list">
              {rows.map((r) => {
                const port = Number(r.keys[0]);
                return (
                  <li key={port}>
                    <span>
                      {port}
                      {portName(port) && <span className="muted"> {portName(port)}</span>}
                    </span>
                    <b>{fmt(r.value)}</b>
                  </li>
                );
              })}
            </ol>
          </State>
        </div>
      </div>
    </>
  );
}

function CountryDetail({ country, places, scope }: { country: MapCountry; places: MapPlace[]; scope: Scope }) {
  return (
    <>
      <Breakdown groups={country.groups} />
      <h3>この国の場所</h3>
      {places.length === 0 ? (
        <p className="muted">地図に出している範囲には、この国の場所がありません。</p>
      ) : (
        <ol className="map-list map-list-wide">
          {places.slice(0, 12).map((p) => (
            <li key={placeKey(p)}>
              <A to={href("/map", { ...scope.params, place: placeKey(p), cc: undefined })}>{p.city ?? "都市が分からない"}</A>
              <span className="muted">送信元 {fmt(p.src_ips)}</span>
              <b>{fmt(p.count)}</b>
            </li>
          ))}
        </ol>
      )}
    </>
  );
}

/** 攻撃元の地図のページ */
export function MapPage() {
  const scope = useScope();
  const q = useGeoMap(scope);
  const data = q.data;
  const [hidden, setHidden] = useState<ReadonlySet<string>>(new Set());
  const [hits, setHits] = useState<LiveHit[]>([]);
  const onLive = useCallback((next: LiveHit[]) => setHits((prev) => [...next.reverse(), ...prev].slice(0, 6)), []);

  const kinds = useMemo(() => byKind(data?.countries.flatMap((c) => c.groups) ?? [], new Set()), [data]);
  const countries = useMemo(
    () =>
      (data?.countries ?? [])
        .map((c) => ({ country: c, kinds: byKind(c.groups, hidden) }))
        .map((c) => ({ ...c, count: c.kinds.reduce((sum, k) => sum + k.count, 0) }))
        .filter((c) => c.count > 0)
        .sort((a, b) => b.count - a.count),
    [data, hidden],
  );
  const maxCountry = countries[0]?.count ?? 1;

  const placeParam = scope.params.place;
  const cc = scope.params.cc;
  const place = placeParam ? data?.places.find((p) => placeKey(p) === placeParam) : undefined;
  const country = cc ? data?.countries.find((c) => (c.code ?? "-") === cc) : undefined;
  const selected = useMemo(() => {
    if (placeParam) return (p: MapPlace) => placeKey(p) === placeParam;
    if (cc) return (p: MapPlace) => (p.country_code ?? "-") === cc;
    return null;
  }, [placeParam, cc]);
  const select = useCallback(
    (p: MapPlace | null) => navigate(href("/map", { ...scope.params, cc: undefined, place: p ? placeKey(p) : undefined }), true),
    [scope.params],
  );

  const span = scope.window.relative ? `直近 ${scope.window.label}` : `選んだ ${fmtSpan(scope.window.span)}`;
  const toggle = (kind: string) =>
    setHidden((prev) => {
      const next = new Set(prev);
      if (next.has(kind)) next.delete(kind);
      else next.add(kind);
      return next;
    });

  return (
    <main className="page">
      <div className="map-layout">
        <Panel
          title="攻撃元の地図"
          note={`${span}に、どこからどんな攻撃が来たか。円の大きさが件数、縁の色が攻撃の種類です。光は件数に比例した割合で飛び、明るい光はいま届いたログです。`}
          className="map-panel"
        >
          <State loading={q.isPending} error={q.error} empty={false} height={420}>
            {data && !data.available && <GeoSetup />}
            {data?.available && (
              <>
                <div className="map-legend">
                  {kinds.map((k) => (
                    <button key={k.kind} type="button" className={`map-key ${hidden.has(k.kind) ? "is-off" : ""}`} aria-pressed={!hidden.has(k.kind)} onClick={() => toggle(k.kind)}>
                      <Dot color={kindVar(k.kind)} />
                      {attackLabel(k.kind)}
                      <b>{fmt(k.count)}</b>
                    </button>
                  ))}
                </div>
                <AttackMap data={data} hidden={hidden} selected={selected} onSelect={select} onLive={onLive} />
                <p className="map-foot muted">
                  {fmt(data.total)} 件のうち {fmt(data.located)} 件の場所が分かりました。場所はアドレスからの推定で、都市はずれることがあります。
                  {data.truncated && " 送信元が多いので、件数の少ないものは数えていません。"}
                  {data.database && <> データ: {data.database.kind.startsWith("DBIP") ? <a href="https://db-ip.com" target="_blank" rel="noreferrer">IP Geolocation by DB-IP</a> : data.database.kind}</>}
                </p>
              </>
            )}
          </State>
        </Panel>

        <div className="map-side">
          <Panel title="国ごとの件数">
            <State loading={q.isPending} error={q.error} empty={countries.length === 0} emptyText="場所の分かる攻撃はありません" height={200}>
              <ol className="map-countries">
                {countries.slice(0, 12).map(({ country: c, kinds: ks, count }) => (
                  <li key={c.code ?? "-"}>
                    <A to={href("/map", { ...scope.params, place: undefined, cc: cc === (c.code ?? "-") ? undefined : (c.code ?? "-") })} className={`map-country ${cc === (c.code ?? "-") ? "is-on" : ""}`} replace>
                      <span className="map-flag" aria-hidden="true">
                        {flag(c.code)}
                      </span>
                      <span className="top-label">{countryName(c.code, c.name)}</span>
                      <span className="top-value">{fmt(count)}</span>
                      <span className="top-track map-stack" aria-hidden="true">
                        {ks.map((k) => (
                          <span key={k.kind} style={{ width: `${(k.count / maxCountry) * 100}%`, background: kindVar(k.kind) }} />
                        ))}
                      </span>
                    </A>
                  </li>
                ))}
              </ol>
            </State>
          </Panel>

          <Panel title="いま届いた攻撃">
            {hits.length === 0 ? (
              <p className="state">新しいログが届くと、ここに並びます</p>
            ) : (
              <ol className="map-ticker">
                {hits.map((h) => (
                  <li key={h.event.id}>
                    <span className="muted nowrap">{fmtTime(h.event.ts)}</span>
                    <span>
                      <span aria-hidden="true">{flag(h.place.country_code)} </span>
                      {placeName(h.place)}
                      <br />
                      <span className="muted">
                        <Dot color={kindVar(h.event.kind)} />
                        {kindLabel(h.event.kind)} {actionLabel(h.event.action)}
                        {h.event.dst_port !== null && ` · ポート ${h.event.dst_port}${portName(h.event.dst_port) ? ` (${portName(h.event.dst_port)})` : ""}`}
                      </span>
                    </span>
                  </li>
                ))}
              </ol>
            )}
          </Panel>
        </div>
      </div>

      {(place || country) && (
        <Panel
          title={place ? `${flag(place.country_code)} ${placeName(place)}` : `${flag(country!.code)} ${countryName(country!.code, country!.name)}`}
          note={`${fmt((place ?? country!).count)} 件 · 送信元 ${fmt((place ?? country!).src_ips)} アドレス`}
          action={
            <A to={href("/map", { ...scope.params, place: undefined, cc: undefined })} replace>
              選択を外す
            </A>
          }
          className="map-detail"
        >
          {place ? <PlaceDetail place={place} scope={scope} /> : <CountryDetail country={country!} places={(data?.places ?? []).filter((p) => (p.country_code ?? "-") === cc)} scope={scope} />}
        </Panel>
      )}
    </main>
  );
}
