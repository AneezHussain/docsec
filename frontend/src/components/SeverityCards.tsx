import { AlertTriangle, ShieldAlert, ShieldCheck, ShieldX } from "lucide-react";

type Counts = {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  FIXABLE: number;
  NOFIX: number;
};

type Props = {
  readonly counts: Counts;
  readonly activeCard?: string | null;
  readonly onCardClick?: (cardKey: string) => void;
};

export function SeverityCards({ counts, activeCard, onCardClick }: Props) {
  const items = [
    { key: "CRITICAL", label: "Critical", value: counts.CRITICAL, cls: "critical", icon: ShieldAlert },
    { key: "HIGH", label: "High", value: counts.HIGH, cls: "high", icon: AlertTriangle },
    { key: "MEDIUM", label: "Medium", value: counts.MEDIUM, cls: "medium", icon: AlertTriangle },
    { key: "LOW", label: "Low", value: counts.LOW, cls: "low", icon: ShieldCheck },
    { key: "FIXABLE", label: "Fix Available", value: counts.FIXABLE, cls: "fixable", icon: ShieldCheck },
    { key: "NOFIX", label: "Without Fix", value: counts.NOFIX, cls: "nofix", icon: ShieldX },
  ] as const;

  return (
    <div className="cards-grid">
      {items.map((item) => {
        const Icon = item.icon;
        const isActive = activeCard === item.key;
        return (
          <button
            key={item.key}
            type="button"
            className={`sev-card ${item.cls} sev-card-selectable ${isActive ? "sev-card-active" : ""}`}
            onClick={() => {
              if (onCardClick) {
                onCardClick(item.key);
              }
            }}
          >
            <div className="sev-head">
              <Icon size={18} />
              <span>{item.label}</span>
            </div>
            <strong>{item.value}</strong>
          </button>
        );
      })}
    </div>
  );
}
