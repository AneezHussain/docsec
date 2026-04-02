import { prom } from "./client";
import type { PromRangeResponse } from "../types";

export async function queryRange(query: string, start: Date, end: Date, step = "30m", lookbackDelta?: number) {
  const params: any = {
    query,
    start: Math.floor(start.getTime() / 1000),
    end: Math.floor(end.getTime() / 1000),
    step,
  };
  if (lookbackDelta !== undefined) {
    params.lookback_delta = lookbackDelta;
  }
  const { data } = await prom.get<PromRangeResponse>("/api/v1/query_range", {
    params,
  });
  return data;
}
