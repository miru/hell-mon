import type { AuditStatus } from "../api";
import { useApi } from "../hooks";

/** 毎日の監査が止まっていれば、どのページでも上に知らせる。動いているか、見張っていなければ何も出さない */
export function AuditNotice() {
  // ライブを止めていても、開いたままの画面で気付けるように、自分で読み直す
  const q = useApi<AuditStatus | null>("/audit", {}, true, 5 * 60_000);
  if (!q.data?.message) return null;
  return (
    <p className="audit-notice" role="alert">
      {q.data.message}
    </p>
  );
}
