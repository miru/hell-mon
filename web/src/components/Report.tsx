import type { ReactNode } from "react";
import type { ReportBlock, ReportLine } from "../api";

/** 1 行の文。攻撃者が書いた文字列も入るので、文字としてだけ出し、リンクにもしない */
function Line({ line }: { line: ReportLine }) {
  return (
    <>
      {line.map((s, i) => {
        if (s.style === "strong") return <strong key={i}>{s.text}</strong>;
        if (s.style === "code") return <code key={i}>{s.text}</code>;
        return <span key={i}>{s.text}</span>;
      })}
    </>
  );
}

const plain = (line: ReportLine) => line.map((s) => s.text).join("");

/** 重大度や判断のような短い値は、途中で折り返さない */
function cellClass(cell: ReportLine) {
  const length = plain(cell).length;
  if (length === 0) return "is-blank";
  return length <= 12 ? "nowrap" : undefined;
}

function Block({ block: b }: { block: ReportBlock }): ReactNode {
  switch (b.type) {
    case "heading":
      // ページの見出し (h1) と枠の見出し (h2) の下に置く
      return b.level <= 2 ? (
        <h3 className="report-host">
          <Line line={b.text} />
        </h3>
      ) : (
        <h4>
          <Line line={b.text} />
        </h4>
      );
    case "paragraph":
      return (
        <p>
          <Line line={b.text} />
        </p>
      );
    case "table":
      return (
        <div className="table-wrap">
          <table className="events report-table">
            <thead>
              <tr>
                {b.header.map((cell, i) => (
                  <th key={i}>
                    <Line line={cell} />
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {b.rows.map((row, i) => (
                <tr key={i} className="is-static">
                  {row.map((cell, j) => (
                    // 狭い幅では縦に積み、列の名前を値の前に出す
                    <td key={j} data-label={plain(b.header[j] ?? [])} className={cellClass(cell)}>
                      <div>
                        <Line line={cell} />
                      </div>
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      );
    case "list":
      return <Items items={b.items} />;
    case "details":
      return (
        <details>
          <summary>
            <Line line={b.summary} />
          </summary>
          <Items items={b.items} />
        </details>
      );
  }
}

function Items({ items }: { items: ReportLine[] }) {
  return (
    <ul>
      {items.map((item, i) => (
        <li key={i}>
          <Line line={item} />
        </li>
      ))}
    </ul>
  );
}

/** hell-audit のレポートの本文 */
export function Report({ blocks }: { blocks: ReportBlock[] }) {
  return (
    <div className="report">
      {blocks.map((b, i) => (
        <Block key={i} block={b} />
      ))}
    </div>
  );
}
