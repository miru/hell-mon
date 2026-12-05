import { useCallback, useEffect, useRef, useState } from "react";
import { get, type AggregateResult, type Batch, type EventPage, type LogEvent } from "../api";
import { actionLabel, cssColor, fmt, fmtDateTime, kindColor, kindLabel, KINDS, kindVar } from "../labels";
import { reducedMotion, useBatches, useLive } from "../live";
import { countryLabel, usePlaces } from "../geo";
import { reputationLabel, useReputations } from "../reputation";
import { RepIcon } from "./Rep";
import { href, navigate } from "../nav";
import { Dot } from "./ui";

const WINDOW_MS = 3 * 60 * 1000;
const LANE = 26;
const PAD_RIGHT = 14;

interface Mark {
  at: number; // 画面に届いた時刻 (ms)
  jitter: number; // レーンの中の上下のずれ (-1 から 1)
  event: LogEvent;
}

interface Hover {
  x: number;
  y: number;
  event: LogEvent;
}

/** 届いたイベントが右から入って左へ流れていく帯。種類ごとに 1 本のレーン */
export function LiveLane() {
  const live = useLive();
  const canvas = useRef<HTMLCanvasElement>(null);
  const marks = useRef<Mark[]>([]);
  const frozenAt = useRef<number | null>(null);
  // レーンは、直近 24 時間に届いた種類 (読み込むまでは KINDS の先頭の 6 種類)。新しい種類が届けば足す
  const [lanes, setLanes] = useState<string[]>(KINDS.slice(0, 6));
  const [hover, setHover] = useState<Hover | null>(null);
  const hoverIp = hover?.event.src_ip ?? null;
  const hoverCountry = countryLabel(usePlaces([hoverIp]).get(hoverIp ?? ""));
  const hoverRep = useReputations([hoverIp])(hoverIp);
  const [count, setCount] = useState(0);
  const lanesRef = useRef(lanes);
  lanesRef.current = lanes;

  const add = useCallback((events: LogEvent[], at: (e: LogEvent, i: number) => number) => {
    const unknown = events.map((e) => e.kind).filter((k) => !lanesRef.current.includes(k));
    if (unknown.length) setLanes((prev) => [...new Set([...prev, ...unknown])]);
    events.forEach((event, i) => marks.current.push({ at: at(event, i), jitter: Math.random() * 2 - 1, event }));
  }, []);

  useEffect(() => {
    const abort = new AbortController();
    get<AggregateResult>("/aggregate", { range: "24h", group_by: "kind", limit: 50 }, abort.signal)
      .then((r) => {
        const seen = r.rows.map((row) => String(row.keys[0]));
        if (!seen.length) return;
        const order = (k: string) => (KINDS.includes(k) ? KINDS.indexOf(k) : 99);
        setLanes((prev) => {
          // すでに届いた種類は残す
          const extra = prev.filter((k) => !seen.includes(k) && marks.current.some((m) => m.event.kind === k));
          return [...new Set([...seen, ...extra])].sort((a, b) => order(a) - order(b) || a.localeCompare(b));
        });
      })
      .catch(() => {});
    return () => abort.abort();
  }, []);

  // 開いた直後が空にならないように、直近のイベントを本来の時刻の位置に置く
  useEffect(() => {
    const abort = new AbortController();
    get<EventPage>("/events", { range: "1h", limit: 300 }, abort.signal)
      .then((page) => {
        const now = Date.now();
        add(
          page.events.filter((e) => now - Date.parse(e.ts) < WINDOW_MS),
          (e) => Date.parse(e.ts),
        );
      })
      .catch(() => {});
    return () => abort.abort();
  }, [add]);

  useBatches(
    useCallback(
      (batch: Batch) => {
        const now = Date.now();
        // 1 回分は 1 秒のあいだに届いたものなので、その幅に散らす
        add(batch.events, () => now - Math.random() * 900);
      },
      [add],
    ),
  );

  useEffect(() => {
    frozenAt.current = live.on ? null : Date.now();
  }, [live.on]);

  useEffect(() => {
    const node = canvas.current!;
    const ctx = node.getContext("2d")!;
    const still = reducedMotion();
    let raf = 0;
    let timer = 0;
    let last = -1;

    const draw = () => {
      const now = frozenAt.current ?? Date.now();
      const dpr = window.devicePixelRatio || 1;
      const width = node.clientWidth;
      const height = lanesRef.current.length * LANE;
      if (node.width !== Math.round(width * dpr) || node.height !== Math.round(height * dpr)) {
        node.width = Math.round(width * dpr);
        node.height = Math.round(height * dpr);
      }
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);

      marks.current = marks.current.filter((m) => now - m.at < WINDOW_MS);
      if (marks.current.length > 4000) marks.current = marks.current.slice(-4000);

      const grid = cssColor("--grid");
      const text = cssColor("--text");
      ctx.lineWidth = 1;
      ctx.strokeStyle = grid;
      lanesRef.current.forEach((_, i) => {
        const y = Math.round(i * LANE + LANE / 2) + 0.5;
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      });
      // 1 分ごとの目盛り
      for (let m = 1; m < 3; m++) {
        const x = Math.round(width - PAD_RIGHT - (m * 60_000 * (width - PAD_RIGHT)) / WINDOW_MS) + 0.5;
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
        ctx.stroke();
      }

      const colors = new Map<string, string>();
      for (const m of marks.current) {
        const lane = lanesRef.current.indexOf(m.event.kind);
        if (lane < 0) continue;
        const age = now - m.at;
        if (age < 0) continue;
        const x = width - PAD_RIGHT - (age * (width - PAD_RIGHT)) / WINDOW_MS;
        const y = lane * LANE + LANE / 2 + m.jitter * (LANE / 2 - 6);
        let color = colors.get(m.event.kind);
        if (!color) colors.set(m.event.kind, (color = kindColor(m.event.kind)));
        const fade = Math.min(1, (WINDOW_MS - age) / 20_000);
        ctx.globalAlpha = 0.3 + 0.7 * fade;
        // 届いた瞬間だけ、輪が広がる
        if (!still && age < 700) {
          const k = age / 700;
          ctx.globalAlpha = (1 - k) * 0.7;
          ctx.strokeStyle = color;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.arc(x, y, 3.5 + k * 9, 0, Math.PI * 2);
          ctx.stroke();
          ctx.globalAlpha = 1;
        }
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(x, y, 3.5, 0, Math.PI * 2);
        ctx.fill();
        // 重さが warn 以上のものは輪で囲む (色だけに頼らない)
        if (m.event.severity === "warn" || m.event.severity === "alert") {
          ctx.strokeStyle = text;
          ctx.lineWidth = 1.5;
          ctx.beginPath();
          ctx.arc(x, y, 6, 0, Math.PI * 2);
          ctx.stroke();
        }
      }
      ctx.globalAlpha = 1;
      if (marks.current.length !== last) setCount((last = marks.current.length));
    };

    if (still) {
      draw();
      timer = window.setInterval(draw, 1000);
    } else {
      const loop = () => {
        draw();
        raf = requestAnimationFrame(loop);
      };
      raf = requestAnimationFrame(loop);
    }
    return () => {
      cancelAnimationFrame(raf);
      window.clearInterval(timer);
    };
  }, []);

  const pick = (clientX: number, clientY: number): Hover | null => {
    const node = canvas.current!;
    const rect = node.getBoundingClientRect();
    const px = clientX - rect.left;
    const py = clientY - rect.top;
    const now = frozenAt.current ?? Date.now();
    let best: Hover | null = null;
    let bestDist = 12 * 12;
    for (const m of marks.current) {
      const lane = lanesRef.current.indexOf(m.event.kind);
      const x = rect.width - PAD_RIGHT - ((now - m.at) * (rect.width - PAD_RIGHT)) / WINDOW_MS;
      const y = lane * LANE + LANE / 2 + m.jitter * (LANE / 2 - 6);
      const d = (x - px) ** 2 + (y - py) ** 2;
      if (d < bestDist) {
        bestDist = d;
        best = { x, y, event: m.event };
      }
    }
    return best;
  };

  const open = (event: LogEvent) => {
    const t = Math.floor(Date.parse(event.ts) / 1000);
    navigate(href("/events", { from: String(t - 300), to: String(t + 300), id: String(event.id) }));
  };

  return (
    <div className="lane">
      <ul className="lane-names" style={{ gridAutoRows: LANE }}>
        {lanes.map((kind) => (
          <li key={kind}>
            <Dot color={kindVar(kind)} />
            {kindLabel(kind)}
          </li>
        ))}
      </ul>
      <div className="lane-plot">
        <canvas
          ref={canvas}
          style={{ height: lanes.length * LANE, cursor: hover ? "pointer" : "default" }}
          aria-label={`直近 3 分に届いたイベント ${count} 件`}
          role="img"
          onMouseMove={(e) => setHover(pick(e.clientX, e.clientY))}
          onMouseLeave={() => setHover(null)}
          onClick={(e) => {
            const hit = pick(e.clientX, e.clientY);
            if (hit) open(hit.event);
          }}
        />
        {hover && (
          <div className="lane-tip" style={{ left: hover.x, top: hover.y }}>
            <strong>
              {kindLabel(hover.event.kind)} {actionLabel(hover.event.action)}
            </strong>
            <span>
              {hover.event.src_ip ?? "送信元なし"}
              {hover.event.dst_port !== null ? ` からポート ${hover.event.dst_port}` : ""}
            </span>
            {hoverCountry && <span>{hoverCountry}</span>}
            {hoverRep && hoverRep.level && (
              <span className="rep-line">
                <RepIcon level={hoverRep.level} size={14} />
                VirusTotal: {reputationLabel(hoverRep)}
              </span>
            )}
            <span className="muted">{fmtDateTime(hover.event.ts)}</span>
          </div>
        )}
        <div className="lane-axis" aria-hidden="true">
          <span>3 分前</span>
          <span>2 分前</span>
          <span>1 分前</span>
          <span>{live.on ? "今" : "停止した時点"}</span>
        </div>
      </div>
      <p className="lane-count">
        <b>{fmt(count)}</b>
        直近 3 分
      </p>
    </div>
  );
}
