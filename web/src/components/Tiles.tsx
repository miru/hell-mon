import { animate } from "motion";
import { useEffect, useRef } from "react";
import type { Summary } from "../api";
import { actionLabel, fmt, kindLabel, KINDS, kindVar } from "../labels";
import { reducedMotion } from "../live";
import { href, useLoc } from "../nav";
import { A, Dot } from "./ui";

/** 数が変わったら、前の値から新しい値へ数え上げる */
function Count({ value }: { value: number }) {
  const el = useRef<HTMLSpanElement>(null);
  const shown = useRef(0);
  useEffect(() => {
    const node = el.current;
    if (!node) return;
    if (reducedMotion()) {
      shown.current = value;
      node.textContent = fmt(value);
      return;
    }
    const controls = animate(shown.current, value, {
      duration: 0.7,
      ease: "easeOut",
      onUpdate: (v) => {
        shown.current = v;
        node.textContent = fmt(Math.round(v));
      },
    });
    return () => controls.stop();
  }, [value]);
  return <span ref={el}>{fmt(value)}</span>;
}

/** 直前の同じ長さの期間と比べた増減。増減のよしあしは決めつけず、向きと割合だけ出す */
function Delta({ now, before }: { now: number; before: number }) {
  if (before === 0) return <span className="delta">{now > 0 ? "前の期間は 0" : ""}</span>;
  const ratio = (now - before) / before;
  const pct = Math.abs(ratio * 100);
  if (pct < 0.5) return <span className="delta">前の期間と同じ</span>;
  return (
    <span className="delta">
      {ratio > 0 ? "▲" : "▼"} {pct >= 100 ? Math.round(pct) : pct.toFixed(1)}%
    </span>
  );
}

export function Tiles({ summary }: { summary: Summary }) {
  const { path, params } = useLoc();
  const groups = [...summary.groups].sort((a, b) => {
    const ka = KINDS.indexOf(a.kind);
    const kb = KINDS.indexOf(b.kind);
    return (ka < 0 ? 99 : ka) - (kb < 0 ? 99 : kb) || b.count - a.count;
  });

  return (
    <div className="tiles">
      <div className="tile tile-total">
        <span className="tile-label">すべてのイベント</span>
        <span className="tile-sub">この期間の合計</span>
        <span className="tile-value">
          <Count value={summary.total} />
        </span>
        <Delta now={summary.total} before={summary.previous_total} />
      </div>
      <div className="tile tile-total">
        <span className="tile-label">送信元</span>
        <span className="tile-sub">アドレスの種類の数</span>
        <span className="tile-value">
          <Count value={summary.unique_src_ips} />
        </span>
        <Delta now={summary.unique_src_ips} before={summary.previous_unique_src_ips} />
      </div>
      {groups.map((g) => {
        const on = params.kind === g.kind && params.action === (g.action ?? undefined);
        const next = { ...params, kind: g.kind, action: g.action ?? undefined };
        return (
          <A
            key={`${g.kind}/${g.action}`}
            to={href(path, on ? { ...params, kind: undefined, action: undefined } : next)}
            className={`tile tile-link ${on ? "is-on" : ""}`}
            title={on ? "絞り込みを外す" : "この種類で絞り込む"}
          >
            <span className="tile-label">
              <Dot color={kindVar(g.kind)} />
              {kindLabel(g.kind)}
            </span>
            <span className="tile-sub">{actionLabel(g.action)}</span>
            <span className="tile-value">
              <Count value={g.count} />
            </span>
            <Delta now={g.count} before={g.previous} />
          </A>
        );
      })}
    </div>
  );
}
