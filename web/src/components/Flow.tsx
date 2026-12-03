import { useMemo } from "react";
import type { AggregateResult } from "../api";
import { actionLabel, cssColor, esc, fmt } from "../labels";
import { countryLabel, flag, usePlaces } from "../geo";
import { href, navigate, useLoc } from "../nav";
import { Chart, tooltipBase, useInk } from "./Chart";

const KEEP = 8;

/** 上位だけ名前を残し、残りは「ほか」にまとめる */
function fold(totals: Map<string, number>): Set<string> {
  return new Set(
    [...totals.entries()]
      .sort((a, b) => b[1] - a[1])
      .slice(0, KEEP)
      .map(([key]) => key),
  );
}

/** 送信元から宛先ポート、結果への流れ。帯の太さが件数 */
export function Flow({ data }: { data: AggregateResult }) {
  const ink = useInk();
  const { params } = useLoc();

  const places = usePlaces(data.rows.map((r) => (r.keys[0] === null ? null : String(r.keys[0]))));
  // 場所が引けたら描き直す (places は同じ Map のまま中身が増える)
  const placesKey = data.rows.reduce((n, r) => n + (places.has(String(r.keys[0])) ? 1 : 0), 0);

  const option = useMemo(() => {
    const ipTotals = new Map<string, number>();
    const portTotals = new Map<string, number>();
    for (const row of data.rows) {
      const ip = String(row.keys[0] ?? "");
      const port = String(row.keys[1] ?? "");
      ipTotals.set(ip, (ipTotals.get(ip) ?? 0) + row.value);
      portTotals.set(port, (portTotals.get(port) ?? 0) + row.value);
    }
    const ips = fold(ipTotals);
    const ports = fold(portTotals);
    const links = new Map<string, number>();
    const nodes = new Map<string, { name: string; label: string; depth: number; field?: string; raw?: string; note?: string }>();
    const node = (depth: number, field: string, raw: string, kept: boolean, label: string, note?: string) => {
      const name = kept ? `${depth}:${raw}` : `${depth}:*`;
      if (!nodes.has(name)) {
        nodes.set(name, kept ? { name, label, depth, field, raw, note } : { name, label: "ほか", depth });
      }
      return name;
    };
    for (const row of data.rows) {
      const ip = String(row.keys[0] ?? "");
      const port = String(row.keys[1] ?? "");
      const action = String(row.keys[2] ?? "");
      const country = flag(places.get(ip)?.country_code ?? null);
      const a = node(0, "src_ip", ip, ips.has(ip), country ? `${country} ${ip}` : ip, countryLabel(places.get(ip)));
      const b = node(1, "dst_port", port, ports.has(port) && port !== "", port === "" ? "（なし）" : `ポート ${port}`);
      const c = node(2, "action", action, true, actionLabel(action || null));
      for (const key of [`${a}\t${b}`, `${b}\t${c}`]) links.set(key, (links.get(key) ?? 0) + row.value);
    }
    const colors = [cssColor("--series-1"), cssColor("--series-3"), cssColor("--series-2")];
    return {
      tooltip: {
        ...tooltipBase(ink),
        formatter: (p: { dataType: string; data: { label?: string; source?: string; target?: string; note?: string; raw?: string; field?: string }; value: number }) => {
          if (p.dataType === "edge") {
            const s = nodes.get(p.data.source ?? "")?.label ?? "";
            const t = nodes.get(p.data.target ?? "")?.label ?? "";
            return `${esc(s)} から ${esc(t)}<br><b>${fmt(p.value)}</b> 件`;
          }
          const note = p.data.note ? `<br>${esc(p.data.note)}` : "";
          return `${esc(p.data.raw && p.data.field === "src_ip" ? p.data.raw : (p.data.label ?? ""))}${note}<br><b>${fmt(p.value)}</b> 件`;
        },
      },
      series: [
        {
          type: "sankey",
          left: 4,
          right: 110,
          top: 8,
          bottom: 8,
          nodeWidth: 10,
          nodeGap: 10,
          draggable: false,
          emphasis: { focus: "adjacency" },
          data: [...nodes.values()].map((n) => ({
            ...n,
            itemStyle: { color: n.field ? colors[n.depth] : ink.axis, borderWidth: 0 },
          })),
          links: [...links.entries()].map(([key, value]) => {
            const [source, target] = key.split("\t");
            return { source, target, value };
          }),
          label: {
            color: ink.text,
            fontSize: 12,
            fontFamily: "inherit",
            formatter: (p: { data: { label: string } }) => p.data.label,
          },
          lineStyle: { color: ink.muted, opacity: 0.22, curveness: 0.5 },
        },
      ],
    };
  }, [data, ink, places, placesKey]);

  const on = useMemo(
    () => ({
      click: (p: { dataType: string; data: { field?: string; raw?: string } }) => {
        if (p.dataType !== "node" || !p.data.field || !p.data.raw) return;
        if (p.data.field === "src_ip") navigate(href(`/ip/${encodeURIComponent(p.data.raw)}`, rangeOnly(params)));
        else navigate(href("/", { ...params, [p.data.field]: p.data.raw }));
      },
    }),
    [params],
  );

  return <Chart option={option} height={340} label="送信元から宛先ポートへの流れ" on={on as never} />;
}

function rangeOnly(params: Record<string, string>) {
  return { range: params.range, from: params.from, to: params.to };
}
