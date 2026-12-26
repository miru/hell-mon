import type { ArrivalStatus } from "../api";
import { useApi } from "../hooks";

/** ログが届いていないホストがあれば、どのページでも上に知らせる。届いているか、見張っていなければ何も出さない */
export function ArrivalNotice() {
  // 新着が無いことを知らせるものなので、新着を待たずに自分で読み直す
  const q = useApi<ArrivalStatus | null>("/arrival", {}, true, 60_000);
  if (!q.data?.message) return null;
  return (
    <p className="notice" role="alert">
      {q.data.message}
    </p>
  );
}
