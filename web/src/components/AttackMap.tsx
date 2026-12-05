import { geoNaturalEarth1, geoPath, type GeoProjection } from "d3-geo";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { feature } from "topojson-client";
import type { GeometryCollection, Topology } from "topojson-specification";
import landTopology from "world-atlas/land-110m.json";
import type { Batch, LogEvent } from "../api";
import { countryName, flag, isAttack, lookupPlaces, placeKey, placeName, type GeoMap, type MapPlace, type Place } from "../geo";
import { actionLabel, cssColor, fmt, kindColor, kindLabel, kindVar } from "../labels";
import { reducedMotion, useBatches } from "../live";
import { Dot } from "./ui";

const topology = landTopology as unknown as Topology<{ land: GeometryCollection }>;
const LAND = feature(topology, topology.objects.land);

/** 陸地を描く点の間隔 (px) */
const STEP = 6;
const MAX_ZOOM = 10;

export interface LiveHit {
  event: LogEvent;
  place: Place;
  at: number;
}

interface Props {
  data: GeoMap;
  /** 出さない種類 (凡例で切ったもの) */
  hidden?: ReadonlySet<string>;
  /** 選んでいる場所。これ以外を薄くする。null なら全部ふつうに出す */
  selected?: ((place: MapPlace) => boolean) | null;
  onSelect?: (place: MapPlace | null) => void;
  /** 新着のイベントを地図に流したときに呼ぶ */
  onLive?: (hits: LiveHit[]) => void;
  /** 小さい枠に出すとき。線と名前を減らし、拡大の操作を出さない */
  compact?: boolean;
  className?: string;
}

interface Node {
  place: MapPlace;
  key: string;
  /** 出している種類だけの件数 */
  count: number;
  kinds: { kind: string; count: number }[];
  /** 拡大する前の座標 */
  bx: number;
  by: number;
  r: number;
  /** 線を引く先 (`homes` の番号) と件数。多い順 */
  targets: { to: number; count: number }[];
}

/** 線が集まる先 (サーバー) の、拡大する前の座標 */
interface HomeSpot {
  bx: number;
  by: number;
  label: string;
}

interface Packet {
  bx: number;
  by: number;
  /** 着く先 (`homes` の番号) */
  to: number;
  kind: string;
  start: number;
  dur: number;
  live: boolean;
  arrived?: boolean;
}

interface Ring {
  bx: number;
  by: number;
  kind: string | null;
  start: number;
  big: boolean;
}

interface View {
  k: number;
  tx: number;
  ty: number;
}

/**
 * 地図を切る経度を決める。大西洋の真ん中 (西経 30 度) かベーリング海 (西経 170 度) の、
 * 集まる先から遠いほうで切る。日本が先なら太平洋が真ん中の地図になる
 */
function centerLon(home: { lon: number } | null): number {
  if (!home) return 10;
  const away = (cut: number) => Math.abs(((home.lon - cut + 540) % 360) - 180);
  const cut = away(-30) >= away(-170) ? -30 : -170;
  return cut + 180;
}

/** 始点から終点へ、上にふくらんだ線の通り道 (2 次ベジェ) の制御点 */
function control(x0: number, y0: number, x1: number, y1: number, height: number): [number, number] {
  const dx = x1 - x0;
  const dy = y1 - y0;
  const d = Math.hypot(dx, dy) || 1;
  const lift = Math.min(d * 0.3, height * 0.32);
  // 線に直角な向きのうち、上を向くほう
  let nx = -dy / d;
  let ny = dx / d;
  if (ny > 0) {
    nx = -nx;
    ny = -ny;
  }
  if (Math.abs(ny) < 0.25) ny = -0.25;
  return [(x0 + x1) / 2 + nx * lift, (y0 + y1) / 2 + ny * lift];
}

const bez = (a: number, c: number, b: number, t: number) => (1 - t) * (1 - t) * a + 2 * (1 - t) * t * c + t * t * b;

function alpha(color: string, a: number): string {
  // テーマの色は #rrggbb で書いてあるが、ビルドで #rgb に縮むことがある
  let hex = color.slice(1);
  if (hex.length === 3) hex = [...hex].map((c) => c + c).join("");
  const n = parseInt(hex, 16);
  return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`;
}

/** どこの国 (都市) から、どんな攻撃が来ているかを、サーバーへ飛ぶ光で見せる地図 */
export function AttackMap({ data, hidden, selected = null, onSelect, onLive, compact = false, className }: Props) {
  const wrap = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const [size, setSize] = useState({ w: 0, h: 0 });
  const [hover, setHover] = useState<{ x: number; y: number; node: Node } | null>(null);
  const [zoomed, setZoomed] = useState(false);

  const view = useRef<View>({ k: 1, tx: 0, ty: 0 });
  const dirty = useRef(true);
  const packets = useRef<Packet[]>([]);
  const rings = useRef<Ring[]>([]);
  const selectedRef = useRef(selected);
  selectedRef.current = selected;
  const hiddenRef = useRef(hidden);
  hiddenRef.current = hidden;
  const onLiveRef = useRef(onLive);
  onLiveRef.current = onLive;

  useEffect(() => {
    const node = wrap.current!;
    const observer = new ResizeObserver(() => {
      setSize({ w: node.clientWidth, h: node.clientHeight });
      dirty.current = true;
    });
    observer.observe(node);
    return () => observer.disconnect();
  }, []);

  const home = data.home;
  const center = centerLon(home);
  // 線が集まる先。ホストごとの場所があればそれぞれ、無ければ 1 つだけ
  const homeList = useMemo(() => {
    const list = (data.homes ?? []).filter((h) => h.home);
    if (list.length) {
      const many = list.length > 1;
      return list.map((h) => ({
        host: h.host,
        home: h.home!,
        label: many ? (h.host ?? "ホスト不明") : (h.home!.label ?? h.host ?? "サーバー"),
      }));
    }
    return home ? [{ host: null as string | null, home, label: home.label ?? "サーバー" }] : [];
  }, [data.homes, home]);
  const projection = useMemo<GeoProjection | null>(() => {
    if (size.w < 10 || size.h < 10) return null;
    const pad = compact ? 6 : 12;
    return geoNaturalEarth1()
      .rotate([-center, 0])
      .fitExtent(
        [
          [pad, pad],
          [size.w - pad, size.h - pad],
        ],
        { type: "Sphere" },
      );
  }, [size.w, size.h, center, compact]);
  const projectionRef = useRef(projection);
  projectionRef.current = projection;

  const scene = useMemo(() => {
    if (!projection) return null;
    const nodes: Node[] = [];
    for (const place of data.places) {
      const byKind = new Map<string, number>();
      for (const g of place.groups) {
        if (hidden?.has(g.kind)) continue;
        byKind.set(g.kind, (byKind.get(g.kind) ?? 0) + g.count);
      }
      const kinds = [...byKind.entries()].map(([kind, count]) => ({ kind, count })).sort((a, b) => b.count - a.count);
      const count = kinds.reduce((sum, k) => sum + k.count, 0);
      const xy = projection([place.lon, place.lat]);
      if (!count || !xy) continue;
      // 宛先のホストの場所へ。場所の分からないホストの分は、いちばん多いホストへまとめる
      const to = new Map<number, number>();
      for (const h of place.hosts ?? []) {
        const at = Math.max(0, homeList.findIndex((x) => x.host === h.host));
        to.set(at, (to.get(at) ?? 0) + h.count);
      }
      if (!to.size) to.set(0, count);
      const targets = [...to.entries()].map(([i, c]) => ({ to: i, count: c })).sort((a, b) => b.count - a.count);
      nodes.push({ place, key: placeKey(place), count, kinds, bx: xy[0], by: xy[1], r: 0, targets });
    }
    nodes.sort((a, b) => b.count - a.count);
    const max = nodes[0]?.count ?? 1;
    const total = nodes.reduce((sum, n) => sum + n.count, 0);
    // 狭い画面では円も小さくする
    const shrink = Math.min(1, Math.max(0.5, size.w / 900));
    for (const n of nodes) n.r = ((compact ? 2 : 2.5) + (compact ? 7 : 11) * Math.sqrt(n.count / max)) * shrink;
    // 件数に比例して選ぶための、件数を足し上げた列
    const cumulative: number[] = [];
    let acc = 0;
    for (const n of nodes) cumulative.push((acc += n.count));
    const homes: HomeSpot[] = [];
    for (const h of homeList) {
      const xy = projection([h.home.lon, h.home.lat]);
      homes.push(xy ? { bx: xy[0], by: xy[1], label: h.label } : { bx: NaN, by: NaN, label: h.label });
    }
    const ok = homes.length > 0 && homes.every((h) => Number.isFinite(h.bx));
    return { nodes, max, total, cumulative, homes: ok ? homes : [] };
  }, [data.places, hidden, projection, homeList, compact, size.w]);
  const sceneRef = useRef(scene);
  sceneRef.current = scene;
  const homeHostsRef = useRef<(string | null)[]>([]);
  homeHostsRef.current = homeList.map((h) => h.host);

  // 新着のイベント: 送信元の場所を引いて、その場所から光を飛ばす
  useBatches(
    useCallback((batch: Batch) => {
      const events = batch.events.filter((e) => isAttack(e) && !hiddenRef.current?.has(e.kind)).slice(-60);
      if (!events.length) return;
      void lookupPlaces(events.map((e) => e.src_ip!)).then((places) => {
        const proj = projectionRef.current;
        const hosts = homeHostsRef.current;
        const now = performance.now();
        const hits: LiveHit[] = [];
        for (const event of events) {
          const place = places.get(event.src_ip!);
          if (!place) continue;
          hits.push({ event, place, at: Date.now() });
          const xy = proj?.([place.lon, place.lat]);
          if (!xy || reducedMotion()) continue;
          // 1 回分は 1 秒のあいだに届いたものなので、その幅に散らす
          const start = now + Math.random() * 900;
          const to = Math.max(0, hosts.indexOf(event.host));
          packets.current.push({ bx: xy[0], by: xy[1], to, kind: event.kind, start, dur: 1500 + Math.random() * 500, live: true });
          rings.current.push({ bx: xy[0], by: xy[1], kind: event.kind, start, big: false });
        }
        if (hits.length) onLiveRef.current?.(hits);
      });
    }, []),
  );

  useEffect(() => {
    const node = canvas.current!;
    const ctx = node.getContext("2d")!;
    const layer = document.createElement("canvas");
    const sample = document.createElement("canvas");
    const still = reducedMotion();
    let raf = 0;
    let timer = 0;
    let last = performance.now();
    let debt = 0;

    /** 陸地を点の並びで描いた下地。地図を動かしたときだけ作り直す */
    const buildLayer = (w: number, h: number, dpr: number, proj: GeoProjection) => {
      const v = view.current;
      sample.width = w;
      sample.height = h;
      const sctx = sample.getContext("2d", { willReadFrequently: true })!;
      sctx.setTransform(v.k, 0, 0, v.k, v.tx, v.ty);
      sctx.fillStyle = "#000";
      sctx.beginPath();
      geoPath(proj, sctx)(LAND);
      sctx.fill();
      const pixels = sctx.getImageData(0, 0, w, h).data;

      layer.width = Math.round(w * dpr);
      layer.height = Math.round(h * dpr);
      const lctx = layer.getContext("2d")!;
      lctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      lctx.clearRect(0, 0, w, h);
      lctx.fillStyle = cssColor("--axis");
      lctx.beginPath();
      // 升目を地図と一緒にずらして、動かしているあいだに点がちらつかないようにする
      const ox = ((v.tx % STEP) + STEP) % STEP;
      const oy = ((v.ty % STEP) + STEP) % STEP;
      for (let y = oy; y < h; y += STEP) {
        for (let x = ox; x < w; x += STEP) {
          if (pixels[(Math.floor(y) * w + Math.floor(x)) * 4 + 3]! > 127) {
            lctx.moveTo(x + 1.3, y);
            lctx.arc(x, y, 1.3, 0, Math.PI * 2);
          }
        }
      }
      lctx.fill();
    };

    const draw = () => {
      const now = performance.now();
      const dt = Math.min(100, now - last);
      last = now;
      const proj = projectionRef.current;
      const sc = sceneRef.current;
      const w = node.clientWidth;
      const h = node.clientHeight;
      if (!proj || !sc || w < 10 || h < 10) return;
      const dpr = window.devicePixelRatio || 1;
      if (node.width !== Math.round(w * dpr) || node.height !== Math.round(h * dpr)) {
        node.width = Math.round(w * dpr);
        node.height = Math.round(h * dpr);
        dirty.current = true;
      }
      if (dirty.current) {
        buildLayer(w, h, dpr, proj);
        dirty.current = false;
      }
      const v = view.current;
      const sx = (bx: number) => bx * v.k + v.tx;
      const sy = (by: number) => by * v.k + v.ty;
      const isSelected = selectedRef.current;
      const text = cssColor("--text");
      const panel = cssColor("--panel");
      const colors = new Map<string, string>();
      const color = (kind: string) => {
        let c = colors.get(kind);
        if (!c) colors.set(kind, (c = kindColor(kind)));
        return c;
      };

      ctx.setTransform(1, 0, 0, 1, 0, 0);
      ctx.clearRect(0, 0, node.width, node.height);
      ctx.drawImage(layer, 0, 0);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.lineCap = "round";

      const homes = sc.homes;
      const hasHome = homes.length > 0;
      const spot = (to: number) => homes[to] ?? homes[0]!;

      // 件数の多い場所からサーバーへの、薄い線 (ホストが複数あれば、それぞれへ)
      if (hasHome) {
        const arcs = sc.nodes.slice(0, compact ? 24 : 70);
        for (let i = arcs.length - 1; i >= 0; i--) {
          const n = arcs[i]!;
          const x = sx(n.bx);
          const y = sy(n.by);
          const dim = isSelected && !isSelected(n.place);
          for (const t of n.targets) {
            const hx = sx(spot(t.to).bx);
            const hy = sy(spot(t.to).by);
            if (Math.hypot(hx - x, hy - y) < 6) continue;
            const [cx, cy] = control(x, y, hx, hy, h);
            ctx.strokeStyle = alpha(color(n.kinds[0]!.kind), dim ? 0.05 : 0.12 + 0.3 * Math.sqrt(t.count / sc.max));
            ctx.lineWidth = isSelected && !dim ? 1.6 : 1;
            ctx.beginPath();
            ctx.moveTo(x, y);
            ctx.quadraticCurveTo(cx, cy, hx, hy);
            ctx.stroke();
          }
        }
      }

      // 送信元の場所。円の大きさが件数、色がいちばん多い種類
      for (let i = sc.nodes.length - 1; i >= 0; i--) {
        const n = sc.nodes[i]!;
        const x = sx(n.bx);
        const y = sy(n.by);
        if (x < -20 || y < -20 || x > w + 20 || y > h + 20) continue;
        const dim = isSelected && !isSelected(n.place);
        const c = color(n.kinds[0]!.kind);
        ctx.fillStyle = alpha(c, dim ? 0.1 : 0.28);
        ctx.beginPath();
        ctx.arc(x, y, n.r, 0, Math.PI * 2);
        ctx.fill();
        // 縁を種類の割合で塗り分ける (上から時計回りに、多い順)
        ctx.lineCap = "butt";
        ctx.lineWidth = n.r > 5 ? 2 : 1.25;
        let from = -Math.PI / 2;
        for (const g of n.r > 5 ? n.kinds : n.kinds.slice(0, 1)) {
          const to = n.r > 5 ? from + (g.count / n.count) * Math.PI * 2 : from + Math.PI * 2;
          ctx.strokeStyle = alpha(color(g.kind), dim ? 0.4 : 0.95);
          ctx.beginPath();
          ctx.arc(x, y, n.r, from, to);
          ctx.stroke();
          from = to;
        }
        ctx.lineCap = "round";
      }

      // 期間の件数に比例した割合で、光を飛ばす
      if (!still && hasHome && sc.total > 0) {
        const rate = Math.min(compact ? 5 : 9, 1 + Math.log10(sc.total + 1) * 1.6);
        debt += (rate * dt) / 1000;
        while (debt >= 1) {
          debt -= 1;
          const pick = Math.random() * sc.total;
          let lo = 0;
          let hi = sc.cumulative.length - 1;
          while (lo < hi) {
            const mid = (lo + hi) >> 1;
            if (sc.cumulative[mid]! < pick) lo = mid + 1;
            else hi = mid;
          }
          const n = sc.nodes[lo]!;
          let k = Math.random() * n.count;
          const kind = (n.kinds.find((g) => (k -= g.count) < 0) ?? n.kinds[0]!).kind;
          let m = Math.random() * n.targets.reduce((sum, t) => sum + t.count, 0);
          const to = (n.targets.find((t) => (m -= t.count) < 0) ?? n.targets[0]!).to;
          const far = Math.hypot(spot(to).bx - n.bx, spot(to).by - n.by) / Math.hypot(w, h);
          packets.current.push({ bx: n.bx, by: n.by, to, kind, start: now, dur: 1300 + far * 2600 + Math.random() * 400, live: false });
        }
      }
      if (packets.current.length > 600) packets.current = packets.current.slice(-600);

      if (hasHome) {
        for (const p of packets.current) {
          const t = (now - p.start) / p.dur;
          if (t < 0) continue;
          const target = spot(p.to);
          if (t >= 1) {
            if (!p.arrived) {
              p.arrived = true;
              rings.current.push({ bx: target.bx, by: target.by, kind: p.kind, start: now, big: p.live });
            }
            continue;
          }
          const hx = sx(target.bx);
          const hy = sy(target.by);
          const x0 = sx(p.bx);
          const y0 = sy(p.by);
          const [cx, cy] = control(x0, y0, hx, hy, h);
          // 出だしはゆっくり、着く前に速くなる
          const e = t * t * (3 - 2 * t);
          const c = color(p.kind);
          const tail = p.live ? 0.26 : 0.18;
          const parts = 8;
          for (let i = 0; i < parts; i++) {
            const a = Math.max(0, e - tail * (1 - i / parts));
            const b = Math.max(0, e - tail * (1 - (i + 1) / parts));
            ctx.strokeStyle = alpha(c, ((i + 1) / parts) * (p.live ? 0.95 : 0.6));
            ctx.lineWidth = (p.live ? 2.6 : 1.6) * (0.4 + (0.6 * (i + 1)) / parts);
            ctx.beginPath();
            ctx.moveTo(bez(x0, cx, hx, a), bez(y0, cy, hy, a));
            ctx.lineTo(bez(x0, cx, hx, b), bez(y0, cy, hy, b));
            ctx.stroke();
          }
          const x = bez(x0, cx, hx, e);
          const y = bez(y0, cy, hy, e);
          if (p.live) {
            ctx.fillStyle = alpha(c, 0.25);
            ctx.beginPath();
            ctx.arc(x, y, 6, 0, Math.PI * 2);
            ctx.fill();
          }
          ctx.fillStyle = p.live ? text : c;
          ctx.beginPath();
          ctx.arc(x, y, p.live ? 2.4 : 1.6, 0, Math.PI * 2);
          ctx.fill();
        }
        packets.current = packets.current.filter((p) => !p.arrived);
      }

      // 広がって消える輪: 新着が出た場所と、光が着いたサーバー
      rings.current = rings.current.filter((r) => now - r.start < 900);
      for (const r of rings.current) {
        const t = (now - r.start) / 900;
        if (t < 0) continue;
        ctx.strokeStyle = alpha(r.kind ? color(r.kind) : text, (1 - t) * (r.big ? 0.9 : 0.5));
        ctx.lineWidth = r.big ? 1.8 : 1.2;
        ctx.beginPath();
        ctx.arc(sx(r.bx), sy(r.by), 4 + t * (r.big ? 22 : 13), 0, Math.PI * 2);
        ctx.stroke();
      }

      // サーバー (ホストごと)
      for (const s of homes) {
        const hx = sx(s.bx);
        const hy = sy(s.by);
        ctx.strokeStyle = alpha(text, 0.35);
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(hx, hy, 9, 0, Math.PI * 2);
        ctx.stroke();
        ctx.fillStyle = panel;
        ctx.strokeStyle = text;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.arc(hx, hy, 4.5, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }

      // 名前: サーバーと、件数の多い場所。重なるものは出さない
      ctx.font = `500 12px ${getComputedStyle(node).fontFamily}`;
      ctx.textBaseline = "middle";
      ctx.lineJoin = "round";
      const taken: [number, number, number, number][] = [];
      const label = (name: string, x: number, y: number, gap: number, strong: boolean) => {
        const width = ctx.measureText(name).width;
        let lx = x + gap;
        if (lx + width > w - 4) lx = x - gap - width;
        const box: [number, number, number, number] = [lx - 3, y - 9, lx + width + 3, y + 9];
        if (box[0] < 0 || box[1] < 0 || box[3] > h) return;
        if (taken.some((t) => box[0] < t[2] && box[2] > t[0] && box[1] < t[3] && box[3] > t[1])) return;
        taken.push(box);
        ctx.strokeStyle = alpha(panel, 0.85);
        ctx.lineWidth = 3.5;
        ctx.strokeText(name, lx, y);
        ctx.fillStyle = strong ? text : alpha(text, 0.82);
        ctx.fillText(name, lx, y);
      };
      for (const s of homes) label(s.label, sx(s.bx), sy(s.by), 13, true);
      const named = isSelected ? sc.nodes.filter((n) => isSelected(n.place)) : sc.nodes;
      for (const n of named.slice(0, compact ? 4 : 9)) {
        label(n.place.city ?? countryName(n.place.country_code, n.place.country), sx(n.bx), sy(n.by), n.r + 5, false);
      }
    };

    if (still) {
      draw();
      timer = window.setInterval(draw, 400);
    } else {
      const loop = () => {
        draw();
        raf = requestAnimationFrame(loop);
      };
      raf = requestAnimationFrame(loop);
    }
    // 明暗が切り替わったら、下地の色を作り直す
    const mq = window.matchMedia("(prefers-color-scheme: dark)");
    const retheme = () => {
      dirty.current = true;
    };
    mq.addEventListener("change", retheme);
    return () => {
      cancelAnimationFrame(raf);
      window.clearInterval(timer);
      mq.removeEventListener("change", retheme);
    };
  }, [compact]);

  // ---- 拡大と移動 ----
  const setView = useCallback((next: View) => {
    const node = canvas.current!;
    const w = node.clientWidth;
    const h = node.clientHeight;
    const k = Math.min(MAX_ZOOM, Math.max(1, next.k));
    view.current = {
      k,
      tx: Math.min(0, Math.max(w - w * k, next.tx)),
      ty: Math.min(0, Math.max(h - h * k, next.ty)),
    };
    dirty.current = true;
    setZoomed(k > 1.001);
  }, []);

  const zoomAt = useCallback(
    (factor: number, x?: number, y?: number) => {
      const node = canvas.current!;
      const v = view.current;
      const px = x ?? node.clientWidth / 2;
      const py = y ?? node.clientHeight / 2;
      const k = Math.min(MAX_ZOOM, Math.max(1, v.k * factor));
      const f = k / v.k;
      setView({ k, tx: px - (px - v.tx) * f, ty: py - (py - v.ty) * f });
    },
    [setView],
  );

  // 大きさが変わったら、はみ出さない位置に直す
  useEffect(() => {
    if (size.w) setView(view.current);
  }, [size.w, size.h, setView]);

  useEffect(() => {
    if (compact) return;
    const node = canvas.current!;
    // ページの送りを邪魔しないように、Ctrl か ⌘ を押しているとき (とピンチ) だけ拡大する
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return;
      e.preventDefault();
      const rect = node.getBoundingClientRect();
      zoomAt(Math.exp(-e.deltaY * 0.01), e.clientX - rect.left, e.clientY - rect.top);
    };
    node.addEventListener("wheel", onWheel, { passive: false });
    return () => node.removeEventListener("wheel", onWheel);
  }, [compact, zoomAt]);

  const pick = (clientX: number, clientY: number) => {
    const sc = sceneRef.current;
    if (!sc) return null;
    const rect = canvas.current!.getBoundingClientRect();
    const px = clientX - rect.left;
    const py = clientY - rect.top;
    const v = view.current;
    let best: { x: number; y: number; node: Node } | null = null;
    let bestDist = Infinity;
    for (const n of sc.nodes) {
      const x = n.bx * v.k + v.tx;
      const y = n.by * v.k + v.ty;
      const d = Math.hypot(x - px, y - py);
      // 小さい円が大きい円の下に隠れないように、円の縁からの近さで比べる
      const score = d - n.r;
      if (d <= Math.max(n.r + 3, 9) && score < bestDist) {
        bestDist = score;
        best = { x, y, node: n };
      }
    }
    return best;
  };

  const drag = useRef<{ id: number; x: number; y: number; moved: boolean } | null>(null);

  const label = scene
    ? `攻撃元の地図。${scene.nodes.length} か所から ${fmt(scene.total)} 件。多い順に ${scene.nodes
        .slice(0, 3)
        .map((n) => placeName(n.place))
        .join("、")}`
    : "攻撃元の地図";

  return (
    <div ref={wrap} className={`map ${className ?? ""}`}>
      <canvas
        ref={canvas}
        role="img"
        aria-label={label}
        style={{ cursor: hover ? "pointer" : zoomed ? "grab" : "default" }}
        onPointerDown={(e) => {
          drag.current = { id: e.pointerId, x: e.clientX, y: e.clientY, moved: false };
        }}
        onPointerMove={(e) => {
          const d = drag.current;
          if (d && d.id === e.pointerId && e.buttons) {
            const dx = e.clientX - d.x;
            const dy = e.clientY - d.y;
            if (!d.moved && Math.hypot(dx, dy) < 4) return;
            if (!d.moved) e.currentTarget.setPointerCapture(e.pointerId);
            d.moved = true;
            d.x = e.clientX;
            d.y = e.clientY;
            const v = view.current;
            if (v.k > 1) setView({ k: v.k, tx: v.tx + dx, ty: v.ty + dy });
            setHover(null);
            return;
          }
          setHover(pick(e.clientX, e.clientY));
        }}
        onPointerUp={(e) => {
          const d = drag.current;
          drag.current = null;
          if (d?.moved) return;
          const hit = pick(e.clientX, e.clientY);
          onSelect?.(hit ? hit.node.place : null);
        }}
        onPointerLeave={() => setHover(null)}
        onDoubleClick={(e) => {
          if (compact) return;
          const rect = e.currentTarget.getBoundingClientRect();
          zoomAt(1.8, e.clientX - rect.left, e.clientY - rect.top);
        }}
      />
      {hover && (
        <div className={`map-tip ${hover.x > size.w * 0.62 ? "is-left" : ""}`} style={{ left: hover.x, top: hover.y }}>
          <strong>
            {flag(hover.node.place.country_code)} {placeName(hover.node.place)}
          </strong>
          <span>
            {fmt(hover.node.count)} 件 · 送信元 {fmt(hover.node.place.src_ips)}
          </span>
          {hover.node.place.groups
            .filter((g) => !hidden?.has(g.kind))
            .slice(0, 4)
            .map((g) => (
              <span key={`${g.kind}/${g.action}`} className="map-tip-row">
                <Dot color={kindVar(g.kind)} />
                {kindLabel(g.kind)} {actionLabel(g.action)}
                <b>{fmt(g.count)}</b>
              </span>
            ))}
        </div>
      )}
      {!compact && (
        <div className="map-zoom">
          <button type="button" onClick={() => zoomAt(1.6)} title="拡大する" aria-label="拡大する">
            +
          </button>
          <button type="button" onClick={() => zoomAt(1 / 1.6)} title="縮小する" aria-label="縮小する" disabled={!zoomed}>
            −
          </button>
          <button type="button" onClick={() => setView({ k: 1, tx: 0, ty: 0 })} title="全体に戻す" aria-label="全体に戻す" disabled={!zoomed}>
            全体
          </button>
        </div>
      )}
    </div>
  );
}
