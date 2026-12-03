import type { MouseEvent, KeyboardEvent } from "react";
import { reputationLabel, reputationTitle, useReputations, type IpReputation, type Level } from "../reputation";

/**
 * 評判のアイコンが使うグラデーション。画面に 1 つだけ置く。
 * 色は styles.css の --rep-* で、明るいテーマと暗いテーマで入れ替わる
 */
export function RepDefs() {
  return (
    <svg width="0" height="0" aria-hidden="true" focusable="false" style={{ position: "absolute" }}>
      <defs>
        {(["red", "yellow", "green"] as const).map((level) => (
          <linearGradient key={level} id={`rep-${level}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0" stopColor={`var(--rep-${level}-hi)`} />
            <stop offset="1" stopColor={`var(--rep-${level}-lo)`} />
          </linearGradient>
        ))}
      </defs>
    </svg>
  );
}

/**
 * 評判のアイコン。色だけでなく形でも見分けられる:
 * 緑は盾にチェック、黄は三角に「!」、赤は八角形に「×」。評判が無ければ点線の盾
 */
export function RepIcon({ level, size = 16 }: { level: Level | null; size?: number }) {
  const common = { width: size, height: size, viewBox: "0 0 24 24", className: `rep-icon rep-icon-${level ?? "none"}`, "aria-hidden": true } as const;
  if (level === "green") {
    return (
      <svg {...common}>
        <path
          fill="url(#rep-green)"
          d="M12 1.8c.3 0 .6.05.9.17l6.4 2.5c.9.35 1.5 1.2 1.5 2.2v4.5c0 4.9-3.1 8.7-7.9 10.8a2.2 2.2 0 0 1-1.8 0C6.3 19.87 3.2 16.07 3.2 11.17v-4.5c0-1 .6-1.85 1.5-2.2l6.4-2.5c.3-.12.6-.17.9-.17Z"
        />
        <path className="rep-shine" d="M12 3.3c.12 0 .24.02.35.07l6.4 2.5c.33.13.55.44.55.8v1.2c0-.36-.22-.67-.55-.8l-6.4-2.5a.95.95 0 0 0-.7 0l-6.4 2.5c-.33.13-.55.44-.55.8v-1.2c0-.36.22-.67.55-.8l6.4-2.5c.11-.05.23-.07.35-.07Z" />
        <path className="rep-glyph" d="m8.2 12.1 2.6 2.6 5-5.4" />
      </svg>
    );
  }
  if (level === "yellow") {
    return (
      <svg {...common}>
        <path fill="url(#rep-yellow)" stroke="url(#rep-yellow)" strokeWidth="3.6" strokeLinejoin="round" d="M12 4.6 20.4 19H3.6Z" />
        <path className="rep-glyph rep-glyph-dark" d="M12 9.3v4.6" />
        <circle className="rep-dot-dark" cx="12" cy="17.1" r="1.25" />
      </svg>
    );
  }
  if (level === "red") {
    return (
      <svg {...common}>
        <path
          fill="url(#rep-red)"
          stroke="url(#rep-red)"
          strokeWidth="2.4"
          strokeLinejoin="round"
          d="M8.6 3.4h6.8l5.2 5.2v6.8l-5.2 5.2H8.6l-5.2-5.2V8.6Z"
        />
        <path className="rep-glyph" d="m9 9 6 6m0-6-6 6" />
      </svg>
    );
  }
  return (
    <svg {...common}>
      <path
        className="rep-none"
        d="M12 2.9 18.9 5.6c.5.2.85.7.85 1.25v4.3c0 4.4-2.8 7.85-7.2 9.8a1.4 1.4 0 0 1-1.1 0c-4.4-1.95-7.2-5.4-7.2-9.8v-4.3c0-.55.35-1.05.85-1.25Z"
      />
    </svg>
  );
}

function openLink(link: string) {
  window.open(link, "_blank", "noopener,noreferrer");
}

/**
 * アドレスの横に置く評判の印。押すと VirusTotal のページを別のタブで開く。
 * 評判を引く設定が無いとき (API キーが無い) と、内側のアドレスには何も出さない。
 * `nested` はリンクの中に置くとき (リンクの中にリンクは置けないので、押したときだけ開く)
 */
export function RepMark({ rep, nested = false, size = 16 }: { rep: IpReputation | null; nested?: boolean; size?: number }) {
  if (!rep || rep.status === "disabled") return null;
  const title = `${reputationTitle(rep)}。押すと VirusTotal を開きます`;
  const icon = <RepIcon level={rep.level} size={size} />;
  const label = <span className="sr-only">{reputationLabel(rep)}</span>;
  if (nested) {
    const open = (e: MouseEvent | KeyboardEvent) => {
      e.preventDefault();
      e.stopPropagation();
      openLink(rep.link);
    };
    return (
      <span
        className="rep-mark"
        role="link"
        tabIndex={0}
        title={title}
        onClick={open}
        onKeyDown={(e) => {
          if (e.key === "Enter") open(e);
        }}
      >
        {icon}
        {label}
      </span>
    );
  }
  return (
    <a className="rep-mark" href={rep.link} target="_blank" rel="noopener noreferrer" title={title} onClick={(e) => e.stopPropagation()}>
      {icon}
      {label}
    </a>
  );
}

/** アドレスを渡すと、覚えている評判の印を出す */
export function Rep({ ip, nested, size }: { ip: string | null | undefined; nested?: boolean; size?: number }) {
  const rep = useReputations([ip])(ip);
  return <RepMark rep={rep} nested={nested} size={size} />;
}

/** 送信元のページに出す、名前の付いた大きめの表示 */
export function RepChip({ rep }: { rep: IpReputation }) {
  const label = reputationLabel(rep);
  return (
    <span className={`rep-chip rep-chip-${rep.level ?? "none"}`} title={reputationTitle(rep)}>
      {label && (
        <>
          <RepIcon level={rep.level} size={20} />
          <span>{label}</span>
        </>
      )}
    </span>
  );
}
