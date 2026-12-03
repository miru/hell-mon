import { useMemo } from "react";
import type { AggregateResult } from "../api";
import { esc, fmt } from "../labels";
import { Chart, tooltipBase, useInk } from "./Chart";

const DAYS = ["月", "火", "水", "木", "金", "土", "日"];

/** 曜日と時刻ごとの件数。時刻はこのブラウザの時間帯で数える */
export function Heatmap({ data }: { data: AggregateResult }) {
  const ink = useInk();
  const option = useMemo(() => {
    const cells = new Map<string, number>();
    for (const row of data.rows) {
      if (row.t === undefined) continue;
      const d = new Date(row.t * 1000);
      const key = `${d.getHours()},${(d.getDay() + 6) % 7}`;
      cells.set(key, (cells.get(key) ?? 0) + row.value);
    }
    const points: [number, number, number][] = [];
    for (let day = 0; day < 7; day++) {
      for (let hour = 0; hour < 24; hour++) points.push([hour, day, cells.get(`${hour},${day}`) ?? 0]);
    }
    const max = Math.max(1, ...points.map((p) => p[2]));
    return {
      grid: { left: 4, right: 8, top: 6, bottom: 4, containLabel: true },
      tooltip: {
        ...tooltipBase(ink),
        formatter: (p: { value: [number, number, number] }) =>
          `<span style="color:${ink.muted}">${esc(DAYS[p.value[1]])}曜 ${p.value[0]} 時台</span><br><b>${fmt(p.value[2])}</b> 件`,
      },
      xAxis: {
        type: "category",
        data: Array.from({ length: 24 }, (_, h) => h),
        axisTick: { show: false },
        axisLine: { show: false },
        axisLabel: { color: ink.muted, fontSize: 11, interval: 2 },
        splitArea: { show: false },
      },
      yAxis: {
        type: "category",
        data: DAYS,
        inverse: true,
        axisTick: { show: false },
        axisLine: { show: false },
        axisLabel: { color: ink.muted, fontSize: 11 },
      },
      visualMap: { show: false, min: 0, max, inRange: { color: [ink.seqLo, ink.seqHi] } },
      series: [
        {
          type: "heatmap",
          data: points,
          itemStyle: { borderColor: ink.surface, borderWidth: 2, borderRadius: 3 },
          emphasis: { itemStyle: { borderColor: ink.text, borderWidth: 1 } },
        },
      ],
    };
  }, [data, ink]);
  return <Chart option={option} height={250} label="曜日と時刻ごとの件数" />;
}
