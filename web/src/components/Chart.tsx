import { BarChart, HeatmapChart, SankeyChart } from "echarts/charts";
import { BrushComponent, GridComponent, TooltipComponent, VisualMapComponent } from "echarts/components";
import * as echarts from "echarts/core";
import type { EChartsCoreOption } from "echarts/core";
import { CanvasRenderer } from "echarts/renderers";
import { useEffect, useRef, useState } from "react";
import { cssColor } from "../labels";
import { reducedMotion } from "../live";

echarts.use([
  BarChart,
  HeatmapChart,
  SankeyChart,
  GridComponent,
  TooltipComponent,
  BrushComponent,
  VisualMapComponent,
  CanvasRenderer,
]);

export interface Ink {
  text: string;
  muted: string;
  grid: string;
  axis: string;
  surface: string;
  raised: string;
  seqLo: string;
  seqHi: string;
}

function readInk(): Ink {
  return {
    text: cssColor("--text"),
    muted: cssColor("--muted"),
    grid: cssColor("--grid"),
    axis: cssColor("--axis"),
    surface: cssColor("--panel"),
    raised: cssColor("--raised"),
    seqLo: cssColor("--seq-lo"),
    seqHi: cssColor("--seq-hi"),
  };
}

/** 今のテーマの色。OS の明暗が切り替わったら読み直す */
export function useInk(): Ink {
  const [ink, setInk] = useState(readInk);
  useEffect(() => {
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const update = () => setInk(readInk());
    mq.addEventListener("change", update);
    return () => mq.removeEventListener("change", update);
  }, []);
  return ink;
}

/** ツールチップの共通の見た目 */
export function tooltipBase(ink: Ink) {
  return {
    backgroundColor: ink.raised,
    borderColor: ink.axis,
    borderWidth: 1,
    padding: [8, 10],
    textStyle: { color: ink.text, fontSize: 12, fontFamily: "inherit" },
    extraCssText: "box-shadow:none;border-radius:6px;max-width:320px;white-space:normal;",
    confine: true,
  };
}

type Handler = (params: never, chart: echarts.ECharts) => void;

interface Props {
  option: EChartsCoreOption;
  height: number;
  label: string;
  on?: Record<string, Handler>;
  /** 描いたあとに 1 回ずつ呼ぶ (範囲選択の有効化など) */
  after?: (chart: echarts.ECharts) => void;
}

export function Chart({ option, height, label, on, after }: Props) {
  const el = useRef<HTMLDivElement>(null);
  const chart = useRef<echarts.ECharts | null>(null);
  const handlers = useRef(on);
  handlers.current = on;

  useEffect(() => {
    const node = el.current!;
    const instance = echarts.init(node, undefined, { renderer: "canvas" });
    chart.current = instance;
    const names = Object.keys(handlers.current ?? {});
    for (const name of names) {
      instance.on(name, (params) => handlers.current?.[name]?.(params as never, instance));
    }
    const observer = new ResizeObserver(() => instance.resize());
    observer.observe(node);
    return () => {
      observer.disconnect();
      instance.dispose();
      chart.current = null;
    };
  }, []);

  useEffect(() => {
    const instance = chart.current;
    if (!instance) return;
    instance.setOption({ animation: !reducedMotion(), ...option }, { notMerge: true });
    after?.(instance);
  }, [option, after]);

  return <div ref={el} className="chart" style={{ height }} role="img" aria-label={label} />;
}
