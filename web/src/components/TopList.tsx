import { motion } from "motion/react";
import type { ReactNode } from "react";
import type { AggregateRow, Key } from "../api";
import { fmt, valueLabel } from "../labels";
import { A } from "./ui";

interface Props {
  field: string;
  rows: AggregateRow[];
  /** 行を押したときの移動先。null なら押せない */
  to: (value: Key) => string | null;
  color?: string;
  /** 行ごとの添え書き (送信元の国など)。空なら出さない */
  note?: (value: Key) => string;
  /** 行の先頭に置く印 (送信元の評判など) */
  mark?: (value: Key) => ReactNode;
}

/** 多い順の一覧。条件を変えると、行が新しい順位へ動く */
export function TopList({ field, rows, to, color = "var(--series-1)", note, mark }: Props) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <ol className="top">
      {rows.map((row) => {
        const value = row.keys[0] ?? null;
        const label = valueLabel(field, value);
        const target = value === null ? null : to(value);
        const extra = value === null ? "" : (note?.(value) ?? "");
        const body = (
          <>
            <span className="top-label" title={extra ? `${label} ${extra}` : label}>
              {value !== null && mark?.(value)}
              {label}
              {extra && <span className="top-note">{extra}</span>}
            </span>
            <span className="top-value">{fmt(row.value)}</span>
            <span className="top-track" aria-hidden="true">
              <motion.span
                className="top-fill"
                style={{ background: color }}
                initial={false}
                animate={{ width: `${Math.max(1.5, (row.value / max) * 100)}%` }}
                transition={{ duration: 0.45, ease: "easeOut" }}
              />
            </span>
          </>
        );
        return (
          <motion.li key={String(value)} layout="position" transition={{ duration: 0.4, ease: "easeInOut" }}>
            {target ? (
              <A to={target} className="top-row top-row-link">
                {body}
              </A>
            ) : (
              <span className="top-row">{body}</span>
            )}
          </motion.li>
        );
      })}
    </ol>
  );
}
