import React from "react";
import type { Severity } from "../types";
import { SEV_BG_CLASS, SEV_COLORS } from "../lib/constants";

const SEV_LABELS: Record<string, string> = {
  CRITICAL: "Critical",
  HIGH: "High",
  MEDIUM: "Medium",
  LOW: "Low",
  INFO: "Info",
  GAP: "Gap",
};

export const SeverityBadge: React.FC<{
  severity: Severity | string;
  label?: string;
  size?: "sm" | "md";
}> = ({ severity, label, size = "sm" }) => {
  const sev = (severity || "INFO").toUpperCase() as Severity;
  const cls = SEV_BG_CLASS[sev] || SEV_BG_CLASS.INFO;
  const rawLabel = label || sev;
  const displayLabel = SEV_LABELS[rawLabel.toUpperCase()] || rawLabel;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-md border font-medium leading-none ${
        size === "sm" ? "px-2 py-1 text-[11px]" : "px-2.5 py-1 text-xs"
      } ${cls}`}
    >
      <span
        className="h-1.5 w-1.5 rounded-full shrink-0"
        style={{ backgroundColor: SEV_COLORS[sev] || SEV_COLORS.INFO }}
      />
      <span>{displayLabel}</span>
    </span>
  );
};
