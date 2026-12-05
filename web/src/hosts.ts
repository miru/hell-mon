// ログを送ってきたホスト (サーバーや機器)。ホストが 2 つ以上あるときだけ、切り替えやホストの列を出す。

import type { HostInfo } from "./api";
import { useApi } from "./hooks";

export function useHosts(): { hosts: HostInfo[]; multi: boolean } {
  const q = useApi<HostInfo[]>("/hosts", {});
  const hosts = q.data ?? [];
  return { hosts, multi: hosts.length > 1 };
}

/** ホストの名前。ログにホストが無いものは「ホスト不明」 */
export const hostLabel = (host: string | null | undefined) => host || "ホスト不明";
