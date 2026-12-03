import type { MouseEvent, ReactNode } from "react";
import { navigate } from "../nav";

/** 画面の中の移動。ページを読み直さずに URL だけ変える */
export function A({
  to,
  children,
  className,
  title,
  replace,
}: {
  to: string;
  children: ReactNode;
  className?: string;
  title?: string;
  replace?: boolean;
}) {
  const onClick = (e: MouseEvent) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
    e.preventDefault();
    navigate(to, replace);
  };
  return (
    <a href={to} onClick={onClick} className={className} title={title}>
      {children}
    </a>
  );
}

export function Panel({
  title,
  note,
  action,
  children,
  className,
}: {
  title: string;
  note?: ReactNode;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`panel ${className ?? ""}`}>
      <header className="panel-head">
        <h2>{title}</h2>
        {note && <p className="panel-note">{note}</p>}
        {action && <div className="panel-action">{action}</div>}
      </header>
      {children}
    </section>
  );
}

/** 読み込み中、失敗、空のときの表示。どれでもなければ中身を出す */
export function State({
  loading,
  error,
  empty,
  emptyText,
  children,
  height,
}: {
  loading: boolean;
  error: Error | null;
  empty: boolean;
  emptyText?: string;
  children: ReactNode;
  height?: number;
}) {
  if (error) {
    return (
      <p className="state state-error" style={{ minHeight: height }}>
        読み込めませんでした: {error.message}
      </p>
    );
  }
  if (loading) {
    return (
      <p className="state" style={{ minHeight: height }}>
        読み込んでいます
      </p>
    );
  }
  if (empty) {
    return (
      <p className="state" style={{ minHeight: height }}>
        {emptyText ?? "この期間と絞り込みに当てはまるイベントはありません"}
      </p>
    );
  }
  return <>{children}</>;
}

export function Dot({ color }: { color: string }) {
  return <span className="dot" style={{ background: color }} aria-hidden="true" />;
}
