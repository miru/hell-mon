import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { get, type Query } from "./api";
import { useLoc, filtersOf, rangeQuery, windowOf, type Window } from "./nav";
import { useLive } from "./live";

/** API を読む。期間や絞り込みを変えたとき、新しい結果が来るまで前の表示を残す */
export function useApi<T>(path: string, query: Query, enabled = true, refetchInterval: number | false = false) {
  return useQuery({
    queryKey: [path, query],
    queryFn: ({ signal }) => get<T>(path, query, signal),
    placeholderData: keepPreviousData,
    enabled,
    refetchInterval,
  });
}

export interface Scope {
  /** API に渡す期間 */
  range: Record<string, string>;
  /** API に渡す絞り込み */
  filters: Record<string, string>;
  window: Window;
  params: Record<string, string>;
}

/** URL から読んだ、今の期間と絞り込み */
export function useScope(): Scope {
  const { params } = useLoc();
  const { now } = useLive();
  return {
    range: rangeQuery(params),
    filters: filtersOf(params),
    window: windowOf(params, now),
    params,
  };
}
