import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { PromRangeResponse } from "../types";
import type { TrendWindow } from "../hooks/queries";

type Props = Readonly<{
  data?: PromRangeResponse;
  isLoading?: boolean;
  isError?: boolean;
  window: TrendWindow;
  onWindowChange: (value: TrendWindow) => void;
}>;

type TooltipProps = Readonly<{
  active?: boolean;
  payload?: Array<{ color: string; name: string; value: number; payload?: { timestampLabel?: string } }>;
}>;

type TrendRow = {
  ts: number;
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
};

const WINDOW_OPTIONS: Array<{ value: TrendWindow; label: string }> = [
  { value: "1m", label: "1 min" },
  { value: "10m", label: "10 min" },
  { value: "1h", label: "1 hour" },
  { value: "24h", label: "24 hours" },
  { value: "1mo", label: "1 month" },
];

const SEVERITY_LINES: Array<{ key: keyof Omit<TrendRow, "ts">; stroke: string }> = [
  { key: "CRITICAL", stroke: "#ff4d4f" },
  { key: "HIGH", stroke: "#ff7a45" },
  { key: "MEDIUM", stroke: "#ffc53d" },
  { key: "LOW", stroke: "#4096ff" },
];

const EMPTY_TREND_ROW: TrendRow = { ts: 0, CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };

function ChartPlaceholder({ message }: Readonly<{ message: string }>) {
  return <div className="panel chart-placeholder">{message}</div>;
}

function CustomTooltip({ active, payload }: TooltipProps) {

  if (active && payload?.length) {
    const timestampLabel = payload[0]?.payload?.timestampLabel;
    return (
      <div
        style={{
          backgroundColor: "#1a1a2e",
          border: "1px solid rgba(255, 255, 255, 0.2)",
          borderRadius: "4px",
          padding: "8px 12px",
        }}
      >
        {timestampLabel ? (
          <div style={{ color: "#dbe5f5", fontSize: "12px", marginBottom: "4px" }}>
            <strong>{timestampLabel}</strong>
          </div>
        ) : null}
        {payload.map((entry) => (
          <div key={entry.name} style={{ color: entry.color, fontSize: "12px" }}>
            <span>{entry.name}: </span>
            <span style={{ fontWeight: "bold" }}>{entry.value}</span>
          </div>
        ))}
      </div>
    );
  }
  return null;
}

export function TrendChart({ data, isLoading, isError, window, onWindowChange }: Props) {
  if (isLoading) {
    return <ChartPlaceholder message="Loading trend data from Prometheus..." />;
  }

  if (isError) {
    return <ChartPlaceholder message="Prometheus is unreachable. Start backend and Prometheus services." />;
  }

  if (data?.status !== "success") {
    return <ChartPlaceholder message="Trend data unavailable" />;
  }

  if (data.data.result.length === 0) {
    return <ChartPlaceholder message="No trend data yet. Run a scan, then wait for Prometheus scrape (about 30 seconds)." />;
  }

  const rows = buildRows(data, window);

  return (
    <div className="panel chart-panel">
      <div className="chart-header">
        <div>
          <h3>CVE Trend</h3>
          <p className="chart-subtext">Shows active images in selected time window. Deleted images disappear at their last sample time.</p>
        </div>
        <select value={window} onChange={(e) => onWindowChange(e.target.value as TrendWindow)}>
          {WINDOW_OPTIONS.map((option) => (
            <option key={option.value} value={option.value}>{option.label}</option>
          ))}
        </select>
      </div>
      <ResponsiveContainer width="100%" height={280}>
        <LineChart data={rows}>
          <CartesianGrid strokeDasharray="3 3" stroke="#243047" />
          <XAxis
            dataKey="ts"
            type="number"
            domain={["dataMin", "dataMax"]}
            tickFormatter={(value) => formatTimestamp(Number(value), window)}
            stroke="#a2b0cc"
          />
          <YAxis stroke="#a2b0cc" />
          <Tooltip content={<CustomTooltip />}/>
          {SEVERITY_LINES.map((line) => (
            <Line key={line.key} type="linear" dataKey={line.key} stroke={line.stroke} strokeWidth={2} dot={false} />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

function buildRows(payload: PromRangeResponse, window: TrendWindow) {
  const map = new Map<number, TrendRow>();

  for (const series of payload.data.result) {
    const severity = normalizeSeverity(series.metric.severity);
    for (const [ts, value] of series.values) {
      const key = Number(ts);
      const current = map.get(key) || { ...EMPTY_TREND_ROW, ts: key };
      const n = Number(value);
      if (severity) {
        current[severity] = n;
      }
      map.set(key, current);
    }
  }

  const sortedTimestamps = Array.from(map.keys()).sort((a, b) => a - b);
  if (sortedTimestamps.length === 0) {
    return [];
  }

  return sortedTimestamps.map((ts) => ({
    ...map.get(ts)!,
    time: formatTimestamp(ts, window),
    timestampLabel: formatTimestampFull(ts),
  }));
}

function normalizeSeverity(severity?: string): keyof Omit<TrendRow, "ts"> | null {
  const upper = (severity || "UNKNOWN").toUpperCase();
  if (upper === "CRITICAL" || upper === "HIGH" || upper === "MEDIUM" || upper === "LOW") {
    return upper;
  }
  return null;
}

function formatTimestamp(ts: number, window: TrendWindow): string {
  const d = new Date(ts * 1000);
  if (window === "1mo") {
    return d.toLocaleDateString([], { month: "short", day: "2-digit" });
  }
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

function formatTimestampFull(ts: number): string {
  const d = new Date(ts * 1000);
  return d.toLocaleString([], {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}
