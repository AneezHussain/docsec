import { useId, useMemo, useState } from "react";
import { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } from "recharts";
import type { PromRangeResponse } from "../types";
import type { TrendWindow } from "../hooks/queries";

type Props = Readonly<{
  data?: PromRangeResponse;
  isLoading?: boolean;
  isError?: boolean;
  window: TrendWindow;
  onWindowChange: (value: TrendWindow) => void;
}>;

type ChartData = {
  ts: number;
  timestamp: string;
  timestampLabel: string;
  [key: string]: number | string;
};

type TooltipProps = Readonly<{
  active?: boolean;
  payload?: Array<{ color: string; name: string; value: number; payload?: { timestampLabel?: string } }>;
}>;

type CustomTooltipProps = TooltipProps & Readonly<{
  showActiveOnly: boolean;
}>;

function CustomTooltip({ active, payload, showActiveOnly }: CustomTooltipProps) {
  if (active && payload?.length) {
    const timestampLabel = payload[0]?.payload?.timestampLabel;
    const hoveredPoint = (payload[0]?.payload ?? {}) as Record<string, unknown>;
    const colorByName = new Map(payload.map((entry) => [entry.name, entry.color]));

    const sortedTopPayload = Object.entries(hoveredPoint)
      .filter(([key]) => key !== "ts" && key !== "timestamp" && key !== "timestampLabel")
      .map(([name, value]) => ({
        name,
        value: Number(value) || 0,
        color: colorByName.get(name) ?? "#9fd0ff",
      }))
      .filter((entry) => (showActiveOnly ? entry.value > 0 : true))
      .sort((a, b) => b.value - a.value)
      .slice(0, 10);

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
        {sortedTopPayload.length === 0 && showActiveOnly ? (
          <div style={{ color: "#dbe5f5", fontSize: "12px" }}>No active images at this point</div>
        ) : (
          sortedTopPayload.map((entry) => (
            <div key={entry.name} style={{ color: entry.color, fontSize: "12px" }}>
              <span>{entry.name}: </span>
              <span style={{ fontWeight: "bold" }}>{entry.value}</span>
            </div>
          ))
        )}
      </div>
    );
  }
  return null;
}

const CVE_TREND_COLORS = ["#ff4d4f", "#ff7a45", "#ffc53d", "#4096ff"];

export function ImageTrendChart({ data, isLoading, isError, window, onWindowChange }: Props) {
  const [showActiveOnly, setShowActiveOnly] = useState(true);
  const activeOnlyToggleId = useId();

  const chartData = useMemo<ChartData[]>(() => {
    if (data?.status !== "success") {
      return [];
    }
    return buildChartData(data, window);
  }, [data, window]);

  const images = useMemo(() => {
    if (data?.status !== "success") {
      return [] as string[];
    }

    const latestByImage = new Map<string, number>();

    for (const series of data.data.result) {
      const image = series.metric.image || "unknown";
      let latest = 0;

      for (let idx = series.values.length - 1; idx >= 0; idx -= 1) {
        const parsed = Number(series.values[idx][1]);
        if (Number.isFinite(parsed)) {
          latest = parsed;
          break;
        }
      }

      latestByImage.set(image, Math.max(latestByImage.get(image) ?? 0, latest));
    }

    return Array.from(latestByImage.entries())
      .sort((a, b) => {
        if (b[1] !== a[1]) {
          return b[1] - a[1];
        }
        return a[0].localeCompare(b[0]);
      })
      .slice(0, 10)
      .map(([image]) => image);
  }, [data]);

  if (isLoading) {
    return <div className="panel chart-placeholder">Loading image trend data from Prometheus...</div>;
  }

  if (isError) {
    return <div className="panel chart-placeholder">Prometheus is unreachable. Start backend and Prometheus services.</div>;
  }

  if (data?.status !== "success") {
    return <div className="panel chart-placeholder">Image trend data unavailable</div>;
  }

  if (data.data.result.length === 0) {
    return (
      <div className="panel chart-placeholder">
        No image trend data yet. Run a scan, then wait for Prometheus scrape (about 30 seconds).
      </div>
    );
  }

  if (chartData.length === 0) {
    return (
      <div className="panel chart-placeholder">
        No data available for the selected time window.
      </div>
    );
  }

  return (
    <div className="panel chart-panel">
      <div className="chart-header">
        <div>
          <h3>Image CVE Trend</h3>
          <p className="chart-subtext">Shows active images in selected time window. Deleted images disappear at their last sample time.</p>
        </div>
        <div className="chart-controls">
          <label className="chart-toggle" htmlFor={activeOnlyToggleId}>
            <input
              id={activeOnlyToggleId}
              type="checkbox"
              checked={showActiveOnly}
              onChange={(e) => setShowActiveOnly(e.target.checked)}
            />
            <span>Show active only</span>
          </label>
          <select value={window} onChange={(e) => onWindowChange(e.target.value as TrendWindow)}>
            <option value="1m">1 min</option>
            <option value="10m">10 min</option>
            <option value="1h">1 hour</option>
            <option value="24h">24 hours</option>
            <option value="30d">30 days</option>
            <option value="1mo">1 month</option>
          </select>
        </div>
      </div>

      <ResponsiveContainer width="100%" height={280}>
        <LineChart data={chartData}>
          <CartesianGrid strokeDasharray="3 3" stroke="#243047" />
          <XAxis
            dataKey="ts"
            type="number"
            domain={["dataMin", "dataMax"]}
            tickFormatter={(value) => formatTimestamp(Number(value), window)}
            stroke="#a2b0cc"
          />
          <YAxis stroke="#a2b0cc" />
          <Tooltip content={<CustomTooltip showActiveOnly={showActiveOnly} />} />
          {images.map((image, index) => (
            <Line
              key={image}
              type="linear"
              dataKey={image}
              stroke={CVE_TREND_COLORS[index % CVE_TREND_COLORS.length]}
              strokeWidth={2}
              dot={false}
              isAnimationActive={false}
              connectNulls
            />
          ))}
        </LineChart>
      </ResponsiveContainer>
    </div>
  );
}

function buildChartData(payload: PromRangeResponse, window: TrendWindow): ChartData[] {
  const timestamps = new Set<number>();
  const samplesByImage = new Map<string, Map<number, number>>();

  for (const series of payload.data.result) {
    const imageName = series.metric.image || "unknown";
    if (!samplesByImage.has(imageName)) {
      samplesByImage.set(imageName, new Map<number, number>());
    }
    const imageSamples = samplesByImage.get(imageName)!;

    for (const [rawTs, rawValue] of series.values) {
      const ts = Number(rawTs);
      const value = Number(rawValue);
      if (!Number.isFinite(ts) || !Number.isFinite(value)) {
        continue;
      }
      timestamps.add(ts);
      imageSamples.set(ts, value);
    }
  }

  const sortedTimestamps = Array.from(timestamps).sort((a, b) => a - b);
  if (sortedTimestamps.length === 0) {
    return [];
  }

  const chartData: ChartData[] = sortedTimestamps.map((ts) => {
    const entry: ChartData = {
      ts,
      timestamp: formatTimestamp(ts, window),
      timestampLabel: formatTimestampFull(ts),
    };

    for (const [imageName, imageSamples] of samplesByImage.entries()) {
      entry[imageName] = imageSamples.has(ts) ? imageSamples.get(ts)! : 0;
    }

    return entry;
  });

  return chartData;
}

function formatTimestamp(ts: number, window: TrendWindow): string {
  const d = new Date(ts * 1000);
  if (window === "30d" || window === "1mo") {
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
