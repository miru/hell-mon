import type * as echarts from "echarts/core";
import { useCallback, useMemo } from "react";
import type { AggregateResult } from "../api";
import { actionLabel, cssColor, esc, fmt, fmtMinute, fmtTime, kindColor, kindLabel, kindSlot, kindVar } from "../labels";
import { href, navigate, useLoc } from "../nav";
import { Chart, tooltipBase, useInk } from "./Chart";
import { Dot } from "./ui";
import { hostLabel } from "../hosts";

/** 1 つの種類の中で動きごとに色を分けるときの、決まった順番 */
const ACTION_ORDER = ["drop", "ban", "login_fail", "invalid_user", "login_ok", "sudo", "sudo_denied", "denied", "allowed", "request"];
const ACTION_SLOT: Record<string, number> = {
  drop: 1,
  ban: 2,
  login_fail: 1,
  invalid_user: 2,
  login_ok: 3,
  sudo: 1,
  sudo_denied: 2,
  denied: 1,
  allowed: 2,
  request: 1,
};

interface Props {
  data: AggregateResult;
  /** 系列の分け方。種類ごとか、(種類を絞ったあとの) 動きごとか、ホストごと */
  by: "kind" | "action" | "host";
  height?: number;
}

/** 件数の移り変わり。横になぞると、その範囲に期間を絞る */
export function TimeSeries({ data, by, height = 260 }: Props) {
  const ink = useInk();
  const { path, params } = useLoc();
  const bucket = data.bucket ?? 60;

  const { times, series } = useMemo(() => {
    const start = Math.floor(data.range.from / bucket) * bucket;
    const times: number[] = [];
    for (let t = start; t < data.range.to; t += bucket) times.push(t);
    const index = new Map(times.map((t, i) => [t, i]));
    const byKey = new Map<string, number[]>();
    for (const row of data.rows) {
      const key = String(row.keys[0] ?? "");
      const i = index.get(row.t ?? -1);
      if (i === undefined) continue;
      let values = byKey.get(key);
      if (!values) byKey.set(key, (values = new Array<number>(times.length).fill(0)));
      values[i] = (values[i] ?? 0) + row.value;
    }
    const order = (key: string) => {
      const i = ACTION_ORDER.indexOf(key);
      return i < 0 ? 99 : i;
    };
    const kindOrder = (key: string) => kindSlot(key) * 1000 + (key.charCodeAt(0) || 0);
    const keys = [...byKey.keys()].sort((a, b) =>
      by === "kind" ? kindOrder(a) - kindOrder(b) : by === "host" ? a.localeCompare(b) : order(a) - order(b),
    );
    // ホストは名前の順に色の枠を割り当てる (8 つを超えたら繰り返す)
    const slot = (key: string) => (by === "host" ? (keys.indexOf(key) % 8) + 1 : (ACTION_SLOT[key] ?? 4));
    const series = keys.map((key) => ({
      key,
      name: by === "kind" ? kindLabel(key) : by === "host" ? hostLabel(key) : actionLabel(key),
      css: by === "kind" ? kindVar(key) : `var(--series-${slot(key)})`,
      color: by === "kind" ? kindColor(key) : cssColor(`--series-${slot(key)}`),
      values: byKey.get(key)!,
    }));
    return { times, series };
    // ink が変わったら色を読み直す
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, by, bucket, ink]);

  const long = data.range.to - data.range.from > 2 * 86400;
  const option = useMemo(
    () => ({
      grid: { left: 8, right: 12, top: 12, bottom: 4, containLabel: true },
      tooltip: {
        ...tooltipBase(ink),
        trigger: "axis",
        axisPointer: { type: "shadow", shadowStyle: { color: ink.grid, opacity: 0.5 } },
        formatter: (items: { dataIndex: number; seriesIndex: number; value: number }[]) => {
          const i = items[0]?.dataIndex ?? 0;
          const t = (times[i] ?? 0) * 1000;
          const total = items.reduce((sum, it) => sum + it.value, 0);
          const lines = items
            .filter((it) => it.value > 0)
            .reverse()
            .map((it) => {
              const s = series[it.seriesIndex]!;
              return `<div style="display:flex;gap:8px;align-items:center"><span style="width:8px;height:8px;border-radius:2px;background:${s.color}"></span><span style="flex:1">${esc(s.name)}</span><b>${fmt(it.value)}</b></div>`;
            })
            .join("");
          return `<div style="color:${ink.muted};margin-bottom:4px">${esc(fmtMinute(t))} から ${esc(fmtTime(t + bucket * 1000))}</div>${lines}<div style="display:flex;gap:8px;margin-top:4px;border-top:1px solid ${ink.grid};padding-top:4px"><span style="flex:1">合計</span><b>${fmt(total)}</b></div>`;
        },
      },
      xAxis: {
        type: "category",
        data: times,
        axisTick: { show: false },
        axisLine: { lineStyle: { color: ink.axis } },
        axisLabel: {
          color: ink.muted,
          fontSize: 11,
          hideOverlap: true,
          formatter: (v: string) => (long ? fmtMinute(Number(v) * 1000) : fmtTime(Number(v) * 1000)),
        },
      },
      yAxis: {
        type: "value",
        minInterval: 1,
        splitNumber: 4,
        axisLabel: { color: ink.muted, fontSize: 11 },
        splitLine: { lineStyle: { color: ink.grid } },
      },
      brush: {
        xAxisIndex: 0,
        brushMode: "single",
        brushStyle: { color: ink.muted, opacity: 0.18, borderWidth: 0 },
        throttleType: "debounce",
      },
      series: series.map((s) => ({
        type: "bar",
        stack: "all",
        name: s.name,
        data: s.values,
        itemStyle: { color: s.color, borderColor: ink.surface, borderWidth: times.length > 100 ? 0 : 1 },
        barCategoryGap: times.length > 100 ? "12%" : "22%",
        emphasis: { disabled: true },
        animationDurationUpdate: 500,
      })),
    }),
    [ink, times, series, bucket, long],
  );

  const enableBrush = useCallback((chart: echarts.ECharts) => {
    chart.dispatchAction({
      type: "takeGlobalCursor",
      key: "brush",
      brushOption: { brushType: "lineX", brushMode: "single" },
    });
  }, []);

  const on = useMemo(
    () => ({
      brushEnd: (e: { areas?: { coordRange?: [number, number] }[] }, chart: echarts.ECharts) => {
        const range = e.areas?.[0]?.coordRange;
        chart.dispatchAction({ type: "brush", areas: [] });
        if (!range) return;
        const from = times[Math.max(0, Math.min(range[0], range[1]))];
        const last = times[Math.min(times.length - 1, Math.max(range[0], range[1]))];
        if (from === undefined || last === undefined) return;
        const rest = { ...params };
        delete rest.range;
        navigate(href(path, { ...rest, from: String(from), to: String(last + bucket) }));
      },
    }),
    [times, bucket, params, path],
  );

  return (
    <div>
      <ul className="legend">
        {series.map((s) => (
          <li key={s.key}>
            <Dot color={s.css} />
            {s.name}
          </li>
        ))}
      </ul>
      <Chart option={option} height={height} label="件数の移り変わり" on={on as never} after={enableBrush} />
    </div>
  );
}
