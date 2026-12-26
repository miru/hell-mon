import { useInfiniteQuery } from "@tanstack/react-query";
import { Fragment, useEffect, useState, type ReactNode } from "react";
import { apiUrl, get, type EventPage, type LogEvent, type Query } from "../api";
import { actionLabel, fieldLabel, fmtDateTime, kindLabel, kindVar, valueLabel } from "../labels";
import { countryCode, countryLabel, networkLabel, placeName, flag, useNetworks, usePlaces, type Place } from "../geo";
import { href } from "../nav";
import { A, Dot, State } from "./ui";
import { RepMark } from "./Rep";
import { hostLabel, useHosts } from "../hosts";
import { reputationLabel, useReputations } from "../reputation";

/** 1 行で読める要約。種類ごとにいちばん知りたい項目を出す */
function gist(e: LogEvent): string {
  const a = e.attrs;
  switch (e.kind) {
    case "nginx_access":
    case "apache_access":
      return a.path !== undefined ? `${a.method ?? ""} ${a.path} ${a.status ?? ""}` : String(a.request ?? "");
    case "sshd":
      return a.user !== undefined ? `ユーザー ${a.user}${a.method ? `（${a.method}）` : ""}` : "";
    case "sudo":
      return `${a.user ?? ""}: ${a.command ?? a.reason ?? ""}`;
    case "firewall":
      return [a.rule === "log" ? a.prefix : a.rule, a.zone, e.proto, a.tcp_flags].filter(Boolean).join(" ");
    case "modsecurity":
      return [a.rule_id, a.msg, a.uri].filter(Boolean).join(" ");
    case "selinux":
      return `${a.comm ?? ""} ${a.permission ?? ""} ${a.tclass ?? ""} ${a.path ?? a.name ?? ""}`.trim();
    case "apparmor":
      return [a.profile, a.operation, a.permission !== a.operation && a.permission, a.name ?? a.capability ?? a.peer ?? a.family].filter(Boolean).join(" ");
    case "webscan":
      return `${a.class ?? ""} ${a.method ?? ""} ${a.path ?? ""} ${a.status ?? ""}`.trim();
    case "webscan_ban":
    case "portscan_ban":
      return a.message !== undefined
        ? String(a.message)
        : [a.prefix !== undefined ? `/${a.prefix}` : "", a.class ?? a.rule, a.hits !== undefined ? `${a.hits} 回` : "", a.reason]
            .filter(Boolean)
            .join(" ");
    default:
      return "";
  }
}

/** 「🇳🇱 オランダ · Amsterdam」。場所が分からなければ空 */
function where(place: Place | null | undefined): string {
  return place ? `${flag(place.country_code)} ${placeName(place)}`.trim() : "";
}

function Detail({ event, range }: { event: LogEvent; range: Record<string, string | undefined> }) {
  const places = usePlaces([event.src_ip, event.dst_ip]);
  const networks = useNetworks([event.src_ip, event.dst_ip]);
  const srcRep = useReputations([event.src_ip])(event.src_ip);
  const t = Math.floor(Date.parse(event.ts) / 1000);
  const fields: [string, ReactNode][] = [
    ["時刻", `${fmtDateTime(event.ts)}（${event.ts}）`],
    ["ホスト", event.host ?? ""],
    ["重さ", event.severity],
    ["送信元", event.src_ip ? `${event.src_ip}${event.src_port !== null ? ` ポート ${event.src_port}` : ""}` : ""],
    ["送信元の国 (推定)", event.src_ip ? where(places.get(event.src_ip)) : ""],
    ["送信元の組織", event.src_ip ? networkLabel(networks.get(event.src_ip)) : ""],
    [
      "送信元の評判 (VirusTotal)",
      srcRep && srcRep.status !== "disabled" ? (
        <>
          <RepMark rep={srcRep} />
          {reputationLabel(srcRep)}
        </>
      ) : (
        ""
      ),
    ],
    ["宛先", event.dst_ip ? `${event.dst_ip}${event.dst_port !== null ? ` ポート ${event.dst_port}` : ""}` : ""],
    ["宛先の国 (推定)", event.dst_ip ? where(places.get(event.dst_ip)) : ""],
    ["宛先の組織", event.dst_ip ? networkLabel(networks.get(event.dst_ip)) : ""],
    ["プロトコル", event.proto ?? ""],
    ...Object.entries(event.attrs).map(
      ([key, value]) => [fieldLabel(`attr.${key}`), valueLabel(`attr.${key}`, value)] as [string, string],
    ),
  ];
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
      <p className="detail-label">生の行（秘密らしい部分は *** に置き換え済み）</p>
      <pre className="raw">{event.raw}</pre>
      <p className="detail-links">
        <A to={href("/events", { from: String(t - 300), to: String(t + 300), id: String(event.id) })}>
          前後 5 分のすべてのログを見る
        </A>
        {event.src_ip && <A to={href(`/ip/${encodeURIComponent(event.src_ip)}`, range)}>この送信元を見る</A>}
        {srcRep && (
          <a href={srcRep.link} target="_blank" rel="noopener noreferrer">
            送信元を VirusTotal で見る ↗
          </a>
        )}
        <a href={apiUrl(`/events/${event.id}`)} target="_blank" rel="noreferrer">
          API で開く
        </a>
      </p>
    </div>
  );
}

interface Props {
  query: Query;
  /** 最初から開いておくイベント */
  openId?: number;
  pageSize?: number;
  /** 続きを読むボタンを出すか */
  more?: boolean;
  range: Record<string, string | undefined>;
  /**
   * 送信元の国の列。short は旗とコードだけ (幅の狭い枠で使う。名前はマウスを乗せると出る)、
   * none は列を出さない (送信元が 1 つに決まっているページで使う)
   */
  country?: "full" | "short" | "none";
}

export function EventTable({ query, openId, pageSize = 50, more = true, range, country = "full" }: Props) {
  const [open, setOpen] = useState<number | null>(openId ?? null);
  // ホストが 2 つ以上あり、1 つに絞っていなければ、ホストの列を出す
  const hostCol = useHosts().multi && !query.host;
  useEffect(() => setOpen(openId ?? null), [openId]);

  const q = useInfiniteQuery({
    queryKey: ["/events", query, pageSize],
    queryFn: ({ pageParam, signal }) =>
      get<EventPage>("/events", { ...query, limit: pageSize, cursor: pageParam }, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
  const events = q.data?.pages.flatMap((p) => p.events) ?? [];
  const places = usePlaces(country === "none" ? [] : events.map((e) => e.src_ip));
  // 送信元が 1 つに決まっているページでは、行ごとの評判の印も出さない
  const reputation = useReputations(country === "none" ? [] : events.map((e) => e.src_ip));

  // 指定されたイベントが読み込まれたら、見える位置まで送る
  const found = openId !== undefined && events.some((e) => e.id === openId);
  useEffect(() => {
    if (!found) return;
    document.getElementById(`event-${openId}`)?.scrollIntoView({ block: "center" });
  }, [found, openId]);

  return (
    <State loading={q.isPending} error={q.error} empty={events.length === 0}>
      <div className="table-wrap">
        <table className="events">
          <thead>
            <tr>
              <th>時刻</th>
              {hostCol && <th>ホスト</th>}
              <th>種類</th>
              <th>送信元</th>
              {country !== "none" && <th>国</th>}
              <th className="num">宛先ポート</th>
              <th>内容</th>
            </tr>
          </thead>
          <tbody>
            {events.map((e) => (
              <Fragment key={e.id}>
                <tr
                  id={`event-${e.id}`}
                  className={`${open === e.id ? "is-open" : ""} ${openId === e.id ? "is-target" : ""}`}
                  onClick={() => setOpen(open === e.id ? null : e.id)}
                >
                  <td className="nowrap">
                    <button type="button" className="row-toggle" aria-expanded={open === e.id}>
                      {fmtDateTime(e.ts)}
                    </button>
                  </td>
                  {hostCol && <td className="nowrap">{hostLabel(e.host)}</td>}
                  <td className="nowrap">
                    <Dot color={kindVar(e.kind)} />
                    {kindLabel(e.kind)} <span className="muted">{actionLabel(e.action)}</span>
                  </td>
                  <td className="nowrap">
                    {country !== "none" && <RepMark rep={reputation(e.src_ip)} />}
                    {e.src_ip ?? ""}
                  </td>
                  {country !== "none" && (
                    <td className="nowrap" title={country === "short" && e.src_ip ? countryLabel(places.get(e.src_ip)) : undefined}>
                      {e.src_ip ? (country === "short" ? countryCode : countryLabel)(places.get(e.src_ip)) : ""}
                    </td>
                  )}
                  <td className="num">{e.dst_port ?? ""}</td>
                  <td className="gist">{gist(e)}</td>
                </tr>
                {open === e.id && (
                  <tr className="detail-row">
                    <td colSpan={(country === "none" ? 5 : 6) + (hostCol ? 1 : 0)}>
                      <Detail event={e} range={range} />
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      </div>
      {more && q.hasNextPage && (
        <button type="button" className="more" onClick={() => q.fetchNextPage()} disabled={q.isFetchingNextPage}>
          {q.isFetchingNextPage ? "読み込んでいます" : "さらに古いイベントを読む"}
        </button>
      )}
    </State>
  );
}
