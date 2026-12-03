import { useState } from "react";
import { apiUrl } from "../api";
import { EventTable } from "../components/EventTable";
import { A, Panel } from "../components/ui";
import { useScope } from "../hooks";
import { href } from "../nav";

/** 掘り下げのいちばん下。条件に当てはまるイベントを 1 件ずつ、生の行まで読む */
export function EventsPage() {
  const scope = useScope();
  const query = { ...scope.range, ...scope.filters };
  const openId = scope.params.id ? Number(scope.params.id) : undefined;
  const url = window.location.origin + apiUrl("/events", query);
  const [copied, setCopied] = useState(false);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(url);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      window.prompt("API の URL", url);
    }
  };

  return (
    <main className="page">
      <header className="subject">
        <p className="crumb">
          <A to={href("/", { ...scope.range, ...scope.filters })}>概観</A> / イベント
        </p>
        <h1>イベント</h1>
      </header>
      <Panel
        title="新しい順"
        note="行を押すと、項目と生の行を開きます。"
        action={
          <button type="button" className="link" onClick={copy}>
            {copied ? "コピーしました" : "同じ条件の API の URL をコピー"}
          </button>
        }
      >
        <EventTable query={query} openId={openId} pageSize={200} range={scope.range} />
      </Panel>
    </main>
  );
}
