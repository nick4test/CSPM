import React, { useCallback, useEffect, useMemo, useState } from "react";
import {
  Radar,
  KeyRound,
  UserCheck,
  Server,
  Globe,
  CheckCircle2,
  XCircle,
  Loader2,
  Play,
  Square,
  Trash2,
  Network,
  LayoutDashboard,
  ShieldCheck,
  Terminal,
  ChevronDown,
  ChevronUp,
  Plus,
} from "lucide-react";
import { apiFetch } from "../lib/api";
import type {
  ScanJob,
  ScannerInfoResponse,
  ScannerTestResult,
  ViewName,
} from "../types";

interface Props {
  isAuthenticated: boolean;
  onScanCompleted: (projectId?: string, activate?: boolean) => Promise<void>;
  onNavigate: (v: ViewName) => void;
  onActiveCountChange?: (count: number) => void;
  onToast: (msg: string) => void;
}

const STATUS_BADGES: Record<ScanJob["status"], string> = {
  queued: "bg-[var(--bg-raised)] text-[var(--text-muted)] border-[var(--border-hairline)]",
  running: "bg-[var(--accent-tint)] text-[var(--accent)] border-[var(--accent)]/30",
  completed: "bg-[var(--positive)]/10 text-[var(--positive)] border-[var(--positive)]/25",
  failed: "bg-[var(--negative)]/10 text-[var(--negative)] border-[var(--negative)]/25",
  cancelled: "bg-[var(--sev-high)]/10 text-[var(--sev-high)] border-[var(--sev-high)]/25",
};

const STATUS_LABELS: Record<ScanJob["status"], string> = {
  queued: "Queued",
  running: "Running",
  completed: "Completed",
  failed: "Failed",
  cancelled: "Cancelled",
};

const DEFAULT_REGIONS = [
  "us-east-1",
  "us-east-2",
  "us-west-1",
  "us-west-2",
  "eu-west-1",
  "eu-central-1",
  "ap-south-1",
  "ap-southeast-1",
];

export const ScanView: React.FC<Props> = ({
  isAuthenticated,
  onScanCompleted,
  onNavigate,
  onActiveCountChange,
  onToast,
}) => {
  const [info, setInfo] = useState<ScannerInfoResponse | null>(null);
  const [loadingInfo, setLoadingInfo] = useState(true);
  const [jobs, setJobs] = useState<ScanJob[]>([]);
  const [selectedJobId, setSelectedJobId] = useState<string>("");

  const [projectName, setProjectName] = useState("");
  const [authMode, setAuthMode] = useState<"profile" | "keys" | "default">("profile");
  const [profile, setProfile] = useState("");
  const [accessKeyId, setAccessKeyId] = useState("");
  const [secretAccessKey, setSecretAccessKey] = useState("");
  const [sessionToken, setSessionToken] = useState("");
  const [showAssumeRole, setShowAssumeRole] = useState(false);
  const [roleArn, setRoleArn] = useState("");
  const [externalId, setExternalId] = useState("");

  const [primaryRegion, setPrimaryRegion] = useState("us-east-1");
  const [extraRegions, setExtraRegions] = useState<string[]>([]);
  const [customRegion, setCustomRegion] = useState("");
  const [lookback, setLookback] = useState(30);
  const [orgAccountsText, setOrgAccountsText] = useState("");
  const [selectedRules, setSelectedRules] = useState<string[]>([]);
  const [activate, setActivate] = useState(true);

  const [testing, setTesting] = useState(false);
  const [testResult, setTestResult] = useState<ScannerTestResult | null>(null);
  const [launching, setLaunching] = useState(false);
  const [formError, setFormError] = useState("");

  const completedNotifiedRef = React.useRef<Set<string>>(new Set());

  const loadInitial = useCallback(async () => {
    if (!isAuthenticated) {
      setLoadingInfo(false);
      return;
    }
    setLoadingInfo(true);
    try {
      const [infoRes, jobsRes] = await Promise.all([
        apiFetch<ScannerInfoResponse>("/scanner/info"),
        apiFetch<{ jobs: ScanJob[] }>("/scanner/jobs"),
      ]);
      setInfo(infoRes);
      setSelectedRules(infoRes.rules.map((r) => r.name));
      if (infoRes.profiles.length > 0) {
        const first = infoRes.profiles[0];
        setProfile((cur) => cur || first.name);
        if (first.region) setPrimaryRegion(first.region);
      } else {
        setAuthMode("keys");
      }
      setJobs(jobsRes.jobs);
      if (jobsRes.jobs.length > 0) {
        setSelectedJobId((cur) => cur || jobsRes.jobs[0].id);
        for (const j of jobsRes.jobs) {
          if (j.status === "completed") completedNotifiedRef.current.add(j.id);
        }
      }
    } catch (e) {
      setFormError(e instanceof Error ? e.message : "Failed to load scanner metadata");
    } finally {
      setLoadingInfo(false);
    }
  }, [isAuthenticated]);

  useEffect(() => {
    loadInitial();
  }, [loadInitial]);

  const activeJobs = useMemo(
    () => jobs.filter((j) => j.status === "queued" || j.status === "running"),
    [jobs]
  );

  useEffect(() => {
    onActiveCountChange?.(activeJobs.length);
  }, [activeJobs.length, onActiveCountChange]);

  useEffect(() => {
    if (!isAuthenticated || activeJobs.length === 0) return;
    let cancelled = false;
    const timer = setInterval(async () => {
      try {
        const res = await apiFetch<{ jobs: ScanJob[] }>("/scanner/jobs");
        if (cancelled) return;
        setJobs(res.jobs);
        for (const j of res.jobs) {
          if (j.status === "completed" && !completedNotifiedRef.current.has(j.id)) {
            completedNotifiedRef.current.add(j.id);
            onToast(`AWS scan finished: ${j.findings_count} findings loaded`);
            await onScanCompleted(j.project?.id, j.activate);
          }
        }
      } catch {
        // transient poll error
      }
    }, 1500);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [isAuthenticated, activeJobs.length, onScanCompleted, onToast]);

  const selectedJob = useMemo(
    () => jobs.find((j) => j.id === selectedJobId) || jobs[0] || null,
    [jobs, selectedJobId]
  );

  const regionOptions = info?.common_regions?.length ? info.common_regions : DEFAULT_REGIONS;

  const toggleExtraRegion = (reg: string) => {
    if (reg === primaryRegion) return;
    setExtraRegions((cur) =>
      cur.includes(reg) ? cur.filter((r) => r !== reg) : [...cur, reg]
    );
  };

  const addCustomRegion = () => {
    const clean = customRegion.trim();
    if (!clean) return;
    if (clean !== primaryRegion && !extraRegions.includes(clean)) {
      setExtraRegions((cur) => [...cur, clean]);
    }
    setCustomRegion("");
  };

  const toggleRule = (name: string) => {
    setSelectedRules((cur) =>
      cur.includes(name) ? cur.filter((r) => r !== name) : [...cur, name]
    );
  };

  const credPayload = () => ({
    auth_mode: authMode,
    profile: profile.trim(),
    aws_access_key_id: accessKeyId.trim(),
    aws_secret_access_key: secretAccessKey.trim(),
    aws_session_token: sessionToken.trim(),
    role_arn: roleArn.trim(),
    external_id: externalId.trim(),
    region: primaryRegion.trim() || "us-east-1",
  });

  const handleTestCredentials = async () => {
    setFormError("");
    setTestResult(null);
    setTesting(true);
    try {
      const res = await apiFetch<ScannerTestResult>("/scanner/test-credentials", {
        method: "POST",
        json: credPayload(),
      });
      setTestResult(res);
    } catch (e) {
      setTestResult({
        ok: false,
        error: e instanceof Error ? e.message : "Credential verification failed",
      });
    } finally {
      setTesting(false);
    }
  };

  const handleLaunchScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setFormError("");
    if (selectedRules.length === 0) {
      setFormError("Select at least one audit rule module");
      return;
    }
    setLaunching(true);
    try {
      const orgAccounts = orgAccountsText
        .split(/[\s,;]+/)
        .map((s) => s.trim())
        .filter(Boolean);

      const res = await apiFetch<{ job: ScanJob }>("/scanner/jobs", {
        method: "POST",
        json: {
          ...credPayload(),
          project_name: projectName.trim(),
          regions: extraRegions,
          lookback,
          org_accounts: orgAccounts,
          rules: selectedRules,
          activate,
        },
      });
      setJobs((cur) => [res.job, ...cur.filter((j) => j.id !== res.job.id)]);
      setSelectedJobId(res.job.id);
      onToast("AWS read-only audit scan started");
    } catch (e) {
      setFormError(e instanceof Error ? e.message : "Failed to start scan");
    } finally {
      setLaunching(false);
    }
  };

  const handleCancelJob = async (id: string) => {
    try {
      const res = await apiFetch<{ job: ScanJob }>(`/scanner/jobs/${encodeURIComponent(id)}/cancel`, {
        method: "POST",
      });
      setJobs((cur) => cur.map((j) => (j.id === id ? res.job : j)));
    } catch (e) {
      onToast(e instanceof Error ? e.message : "Cancel failed");
    }
  };

  const handleDeleteJob = async (id: string) => {
    try {
      await apiFetch(`/scanner/jobs/${encodeURIComponent(id)}`, { method: "DELETE" });
      setJobs((cur) => cur.filter((j) => j.id !== id));
      if (selectedJobId === id) setSelectedJobId("");
    } catch (e) {
      onToast(e instanceof Error ? e.message : "Delete failed");
    }
  };

  if (!isAuthenticated) {
    return (
      <div className="flex flex-1 items-center justify-center p-8">
        <div className="max-w-md rounded-2xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-8 text-center ui-card-shadow animate-ui-enter">
          <div className="mx-auto mb-4 flex h-11 w-11 items-center justify-center rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-raised)] text-[var(--text-secondary)]">
            <Radar className="h-5 w-5" strokeWidth={1.5} />
          </div>
          <h2 className="text-base font-medium text-[var(--text-primary)]">
            Sign in required
          </h2>
          <p className="mt-2 text-xs text-[var(--text-secondary)] leading-relaxed">
            AWS account scanning runs on the backend server and saves results directly into your authenticated project workspace.
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="flex-1 overflow-y-auto px-6 py-8">
      <div className="mx-auto max-w-[1440px] space-y-6 animate-ui-enter">
        {/* Page Header */}
        <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-4 pb-2">
          <div>
            <h1 className="text-[28px] leading-[1.15] font-medium tracking-[-0.02em] text-[var(--text-primary)]">
              AWS read-only audit scanner
            </h1>
            <p className="mt-1.5 text-[13px] text-[var(--text-secondary)]">
              Run the <code className="font-mono text-[var(--text-primary)]">audit</code> ruleset against an AWS account and load results into Overview, Attack Graph, and MCP.
            </p>
          </div>
          <div className="inline-flex h-8 items-center gap-2 shrink-0 text-xs font-medium text-[var(--positive)] bg-[var(--positive)]/10 border border-[var(--positive)]/25 rounded-lg px-3">
            <ShieldCheck className="h-4 w-4" strokeWidth={1.5} /> Read-only AWS API calls
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left: Configuration Form */}
          <form onSubmit={handleLaunchScan} className="lg:col-span-6 space-y-5">
            {/* Credentials Card */}
            <section className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-5 ui-card-shadow space-y-4">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-medium text-[var(--text-primary)] flex items-center gap-2">
                  <KeyRound className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> AWS credentials
                </h2>
                <button
                  type="button"
                  onClick={handleTestCredentials}
                  disabled={testing}
                  className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-raised)] px-3 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] disabled:opacity-60 ui-transition cursor-pointer"
                >
                  {testing ? <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.5} /> : <UserCheck className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.5} />}
                  Test STS identity
                </button>
              </div>

              {/* Mode Switcher */}
              <div className="grid grid-cols-3 gap-1 rounded-lg bg-[var(--bg-deep)] p-1 border border-[var(--border-hairline)]">
                {[
                  { id: "profile", label: "AWS profile" },
                  { id: "keys", label: "Access keys" },
                  { id: "default", label: "IAM role / env" },
                ].map((m) => (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => {
                      setAuthMode(m.id as "profile" | "keys" | "default");
                      setTestResult(null);
                    }}
                    className={`h-7 rounded-md text-xs font-medium ui-transition cursor-pointer ${
                      authMode === m.id
                        ? "bg-[var(--bg-raised)] text-[var(--text-primary)] ui-active-highlight"
                        : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
                    }`}
                  >
                    {m.label}
                  </button>
                ))}
              </div>

              {authMode === "profile" && (
                <div className="space-y-2">
                  <label className="block text-xs font-medium text-[var(--text-secondary)]">
                    Local AWS CLI profile (~/.aws)
                  </label>
                  {info && info.profiles.length > 0 ? (
                    <select
                      value={profile}
                      onChange={(e) => {
                        setProfile(e.target.value);
                        const match = info.profiles.find((p) => p.name === e.target.value);
                        if (match?.region) setPrimaryRegion(match.region);
                      }}
                      className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 text-xs text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
                    >
                      {info.profiles.map((p) => (
                        <option key={p.name} value={p.name}>
                          {p.name} {p.region ? `(${p.region})` : ""}
                        </option>
                      ))}
                    </select>
                  ) : (
                    <input
                      type="text"
                      value={profile}
                      onChange={(e) => setProfile(e.target.value)}
                      placeholder="default or readonly-audit"
                      className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                    />
                  )}
                  {info && info.profiles.length === 0 && (
                    <p className="text-xs text-[var(--sev-high)]">
                      No profiles found in ~/.aws on this host. Enter a profile name or switch to Access keys.
                    </p>
                  )}
                </div>
              )}

              {authMode === "keys" && (
                <div className="space-y-3">
                  <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-3 py-2 text-xs text-[var(--text-secondary)]">
                    Credentials stay in server memory during scan execution and are never persisted to disk, database, or logs.
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                    <div>
                      <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                        AWS access key ID
                      </label>
                      <input
                        type="text"
                        value={accessKeyId}
                        onChange={(e) => setAccessKeyId(e.target.value)}
                        placeholder="AKIA or ASIA key ID"
                        autoComplete="off"
                        className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 font-mono text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                        AWS secret access key
                      </label>
                      <input
                        type="password"
                        value={secretAccessKey}
                        onChange={(e) => setSecretAccessKey(e.target.value)}
                        placeholder="Secret key"
                        autoComplete="off"
                        className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 font-mono text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                      />
                    </div>
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                      AWS session token <span className="font-normal text-[var(--text-muted)]">(optional, required for STS ASIA keys)</span>
                    </label>
                    <input
                      type="password"
                      value={sessionToken}
                      onChange={(e) => setSessionToken(e.target.value)}
                      placeholder="Temporary session token"
                      autoComplete="off"
                      className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 font-mono text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                    />
                  </div>
                </div>
              )}

              {authMode === "default" && (
                <div className="rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] px-3 py-2.5 text-xs text-[var(--text-secondary)]">
                  Uses the default boto3 credential chain on this server (environment variables <span className="font-mono">AWS_*</span>, ECS task role, or EC2 IMDSv2 role).
                </div>
              )}

              {/* Optional STS AssumeRole */}
              <div>
                <button
                  type="button"
                  onClick={() => setShowAssumeRole((v) => !v)}
                  className="inline-flex items-center gap-1.5 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
                >
                  {showAssumeRole ? <ChevronUp className="h-3.5 w-3.5" strokeWidth={1.5} /> : <ChevronDown className="h-3.5 w-3.5" strokeWidth={1.5} />}
                  Cross-account STS AssumeRole (optional)
                </button>
                {showAssumeRole && (
                  <div className="mt-2.5 grid grid-cols-1 sm:grid-cols-2 gap-3 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] p-3">
                    <div>
                      <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                        Role ARN
                      </label>
                      <input
                        type="text"
                        value={roleArn}
                        onChange={(e) => setRoleArn(e.target.value)}
                        placeholder="arn:aws:iam::123456789012:role/ReadOnlyAudit"
                        className="w-full h-8 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-2.5 font-mono text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                      />
                    </div>
                    <div>
                      <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                        External ID (optional)
                      </label>
                      <input
                        type="text"
                        value={externalId}
                        onChange={(e) => setExternalId(e.target.value)}
                        placeholder="Optional ExternalId"
                        className="w-full h-8 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-2.5 font-mono text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                      />
                    </div>
                  </div>
                )}
              </div>

              {testResult && (
                <div
                  className={`rounded-lg border px-3.5 py-2.5 text-xs flex items-start gap-2.5 ${
                    testResult.ok
                      ? "border-[var(--positive)]/30 bg-[var(--positive)]/10 text-[var(--positive)]"
                      : "border-[var(--negative)]/30 bg-[var(--negative)]/10 text-[var(--negative)]"
                  }`}
                >
                  {testResult.ok ? (
                    <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5" strokeWidth={1.5} />
                  ) : (
                    <XCircle className="h-4 w-4 shrink-0 mt-0.5" strokeWidth={1.5} />
                  )}
                  <div className="min-w-0">
                    {testResult.ok ? (
                      <>
                        <div className="font-medium">Connected to account {testResult.account_id}</div>
                        <div className="font-mono text-[11px] truncate opacity-85">{testResult.arn}</div>
                      </>
                    ) : (
                      <div className="break-words">{testResult.error}</div>
                    )}
                  </div>
                </div>
              )}
            </section>

            {/* Scope, Regions & Project Card */}
            <section className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-5 ui-card-shadow space-y-4">
              <h2 className="text-sm font-medium text-[var(--text-primary)] flex items-center gap-2">
                <Globe className="h-4 w-4 text-[var(--text-muted)]" strokeWidth={1.5} /> Scope and regions
              </h2>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                    Project name
                  </label>
                  <input
                    type="text"
                    value={projectName}
                    onChange={(e) => setProjectName(e.target.value)}
                    placeholder="prod-cde-audit"
                    className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                    Primary region
                  </label>
                  <select
                    value={primaryRegion}
                    onChange={(e) => {
                      const val = e.target.value;
                      setPrimaryRegion(val);
                      setExtraRegions((cur) => cur.filter((r) => r !== val));
                    }}
                    className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 font-mono text-xs text-[var(--text-primary)] focus:border-[var(--accent)] focus:outline-none"
                  >
                    {regionOptions.map((r) => (
                      <option key={r} value={r}>{r}</option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-[var(--text-secondary)] mb-2">
                  Additional regions to scan
                </label>
                <div className="flex flex-wrap gap-1.5">
                  {regionOptions.slice(0, 12).map((reg) => {
                    const isPrimary = reg === primaryRegion;
                    const active = isPrimary || extraRegions.includes(reg);
                    return (
                      <button
                        key={reg}
                        type="button"
                        disabled={isPrimary}
                        onClick={() => toggleExtraRegion(reg)}
                        className={`inline-flex h-7 items-center gap-1.5 rounded-md border px-2 font-mono text-[11px] ui-transition cursor-pointer disabled:cursor-default ${
                          isPrimary
                            ? "border-[var(--accent)]/50 bg-[var(--accent-tint)] text-[var(--accent)] font-medium"
                            : active
                            ? "border-[var(--border-strong)] bg-[var(--bg-raised)] text-[var(--text-primary)] font-medium"
                            : "border-[var(--border-hairline)] bg-[var(--bg-deep)] text-[var(--text-muted)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
                        }`}
                      >
                        {isPrimary && <span className="h-1.5 w-1.5 rounded-full bg-[var(--accent)]" />}
                        <span>{reg}</span>
                      </button>
                    );
                  })}
                </div>
                <div className="mt-2 flex gap-2">
                  <input
                    type="text"
                    value={customRegion}
                    onChange={(e) => setCustomRegion(e.target.value)}
                    placeholder="Custom region (e.g. me-central-1)"
                    className="flex-1 h-8 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 font-mono text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={addCustomRegion}
                    className="inline-flex h-8 items-center gap-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-raised)] px-3 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] ui-transition cursor-pointer"
                  >
                    <Plus className="h-3.5 w-3.5" strokeWidth={1.5} /> Add
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                    CloudTrail lookback (days, 1–90)
                  </label>
                  <input
                    type="number"
                    min={1}
                    max={90}
                    value={lookback}
                    onChange={(e) => setLookback(Math.max(1, Math.min(90, Number(e.target.value) || 30)))}
                    className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 font-mono text-xs text-[var(--text-primary)] tabular-nums focus:border-[var(--accent)] focus:outline-none"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                    Trusted org account IDs (optional)
                  </label>
                  <input
                    type="text"
                    value={orgAccountsText}
                    onChange={(e) => setOrgAccountsText(e.target.value)}
                    placeholder="111122223333, 444455556666"
                    className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 font-mono text-xs text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none"
                  />
                </div>
              </div>

              {/* Rule Selection */}
              <div>
                <div className="flex items-center justify-between mb-2">
                  <label className="text-xs font-medium text-[var(--text-secondary)] tabular-nums">
                    Audit rule modules ({selectedRules.length}/{info?.rules.length || 0})
                  </label>
                  <div className="flex items-center gap-2 text-xs">
                    <button
                      type="button"
                      onClick={() => info && setSelectedRules(info.rules.map((r) => r.name))}
                      className="text-[var(--accent)] hover:underline cursor-pointer"
                    >
                      All
                    </button>
                    <span className="text-[var(--border-strong)]">·</span>
                    <button
                      type="button"
                      onClick={() => setSelectedRules([])}
                      className="text-[var(--text-muted)] hover:underline cursor-pointer"
                    >
                      None
                    </button>
                  </div>
                </div>
                {loadingInfo ? (
                  <div className="text-xs text-[var(--text-muted)] py-2">Loading rules</div>
                ) : (
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-1.5">
                    {(info?.rules || []).map((rule) => {
                      const checked = selectedRules.includes(rule.name);
                      return (
                        <button
                          key={rule.name}
                          type="button"
                          onClick={() => toggleRule(rule.name)}
                          className={`flex h-9 items-center justify-between gap-2 rounded-lg border px-2.5 text-left text-xs ui-transition cursor-pointer ${
                            checked
                              ? "border-[var(--accent)]/50 bg-[var(--accent-tint)] text-[var(--text-primary)] font-medium"
                              : "border-[var(--border-hairline)] bg-[var(--bg-deep)] text-[var(--text-muted)] hover:border-[var(--border-strong)]"
                          }`}
                        >
                          <span className="truncate font-mono text-[11px]">{rule.name}</span>
                          <span className="rounded bg-[var(--bg-card)] border border-[var(--border-hairline)] px-1.5 py-0.5 text-[10px] font-mono text-[var(--text-muted)]">
                            {rule.scope === "global" ? "acct" : "reg"}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              <label className="flex items-center gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={activate}
                  onChange={(e) => setActivate(e.target.checked)}
                  className="h-4 w-4 rounded accent-[var(--accent)]"
                />
                Set scanned report as active project on completion
              </label>

              {formError && (
                <div className="rounded-lg border border-[var(--negative)]/30 bg-[var(--negative)]/10 px-3 py-2 text-xs text-[var(--negative)]">
                  {formError}
                </div>
              )}

              <button
                type="submit"
                disabled={launching}
                className="flex h-10 w-full items-center justify-center gap-2 rounded-lg bg-[var(--btn-primary-bg)] px-4 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] disabled:opacity-60 ui-transition cursor-pointer"
              >
                {launching ? <Loader2 className="h-4 w-4 animate-spin" strokeWidth={1.5} /> : <Play className="h-4 w-4" strokeWidth={1.5} />}
                Start AWS security scan
              </button>
            </section>
          </form>

          {/* Right: Live Monitor & Job History */}
          <div className="lg:col-span-6 space-y-5">
            {selectedJob ? (
              <section className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-5 ui-card-shadow space-y-4">
                <div className="flex items-start justify-between gap-3">
                  <div>
                    <div className="flex items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-0.5 text-[11px] font-medium ${
                          STATUS_BADGES[selectedJob.status]
                        }`}
                      >
                        {(selectedJob.status === "running" || selectedJob.status === "queued") && (
                          <Loader2 className="h-3 w-3 animate-spin" strokeWidth={1.5} />
                        )}
                        {STATUS_LABELS[selectedJob.status]}
                      </span>
                      <span className="font-mono text-xs text-[var(--text-muted)] tabular-nums">#{selectedJob.id}</span>
                    </div>
                    <h3 className="mt-2 text-sm font-medium text-[var(--text-primary)]">
                      {selectedJob.project_name}
                    </h3>
                    <p className="mt-0.5 text-xs text-[var(--text-muted)] tabular-nums">
                      Regions: {selectedJob.regions.join(", ")} · {selectedJob.rules.length} rules
                      {selectedJob.account_id ? ` · Account ${selectedJob.account_id}` : ""}
                    </p>
                  </div>

                  {(selectedJob.status === "running" || selectedJob.status === "queued") && (
                    <button
                      type="button"
                      onClick={() => handleCancelJob(selectedJob.id)}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--negative)]/30 bg-[var(--negative)]/10 px-3 text-xs font-medium text-[var(--negative)] hover:bg-[var(--negative)]/20 ui-transition cursor-pointer"
                    >
                      <Square className="h-3 w-3" strokeWidth={1.5} /> Cancel
                    </button>
                  )}
                </div>

                {/* Progress Bar */}
                <div>
                  <div className="flex items-center justify-between text-xs mb-1.5">
                    <span className="text-[var(--text-secondary)] truncate">
                      {selectedJob.status === "running" && selectedJob.current_rule
                        ? `Scanning ${selectedJob.current_rule} (${selectedJob.current_region})`
                        : selectedJob.status === "completed"
                        ? "Audit completed"
                        : selectedJob.status === "failed"
                        ? "Scan failed"
                        : selectedJob.status === "cancelled"
                        ? "Scan cancelled"
                        : "Waiting to start"}
                    </span>
                    <span className="font-mono font-medium text-[var(--text-primary)] tabular-nums">
                      {selectedJob.completed_steps}/{selectedJob.total_steps} ({selectedJob.progress}%)
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-[2px] bg-[var(--bg-deep)]">
                    <div
                      className={`h-full origin-left transition-transform duration-200 ${
                        selectedJob.status === "failed"
                          ? "bg-[var(--negative)]"
                          : selectedJob.status === "completed"
                          ? "bg-[var(--positive)]"
                          : "bg-[var(--accent)]"
                      }`}
                      style={{ transform: `scaleX(${selectedJob.progress / 100})` }}
                    />
                  </div>
                </div>

                {/* Live Counters */}
                <div className="grid grid-cols-3 rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] divide-x divide-[var(--border-hairline)]">
                  <div className="p-3">
                    <div className="text-xs text-[var(--text-muted)]">Findings</div>
                    <div className="mt-1 font-mono text-lg font-medium text-[var(--text-primary)] tabular-nums">
                      {selectedJob.findings_count.toLocaleString()}
                    </div>
                  </div>
                  <div className="p-3">
                    <div className="text-xs text-[var(--text-muted)]">Permission gaps</div>
                    <div className="mt-1 font-mono text-lg font-medium text-[var(--text-primary)] tabular-nums">
                      {selectedJob.permission_gaps_count.toLocaleString()}
                    </div>
                  </div>
                  <div className="p-3">
                    <div className="text-xs text-[var(--text-muted)]">Resource sets</div>
                    <div className="mt-1 font-mono text-lg font-medium text-[var(--text-primary)] tabular-nums">
                      {selectedJob.scanned_categories.toLocaleString()}
                    </div>
                  </div>
                </div>

                {selectedJob.error && (
                  <div className="rounded-lg border border-[var(--negative)]/30 bg-[var(--negative)]/10 px-3 py-2 text-xs text-[var(--negative)] break-words">
                    {selectedJob.error}
                  </div>
                )}

                {selectedJob.status === "completed" && selectedJob.project && (
                  <div className="flex flex-wrap items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={async () => {
                        await onScanCompleted(selectedJob.project?.id, true);
                        onNavigate("graph");
                      }}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg bg-[var(--btn-primary-bg)] px-3 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
                    >
                      <Network className="h-3.5 w-3.5" strokeWidth={1.5} /> Open attack graph
                    </button>
                    <button
                      type="button"
                      onClick={async () => {
                        await onScanCompleted(selectedJob.project?.id, true);
                        onNavigate("overview");
                      }}
                      className="inline-flex h-8 items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-raised)] px-3 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)] ui-transition cursor-pointer"
                    >
                      <LayoutDashboard className="h-3.5 w-3.5 text-[var(--text-muted)]" strokeWidth={1.5} /> View overview
                    </button>
                  </div>
                )}

                {/* Execution Console */}
                <div>
                  <div className="flex items-center gap-1.5 text-xs font-medium text-[var(--text-muted)] mb-2">
                    <Terminal className="h-3.5 w-3.5" strokeWidth={1.5} /> Live audit log
                  </div>
                  <div className="h-56 overflow-y-auto rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-deep)] p-3 font-mono text-[11px] space-y-1 text-[var(--text-secondary)]">
                    {selectedJob.logs.map((line, i) => (
                      <div key={i} className="flex gap-2.5 leading-relaxed">
                        <span className="text-[var(--text-muted)] shrink-0 tabular-nums">
                          {line.ts.slice(11, 19)}
                        </span>
                        <span
                          className={
                            line.level === "error"
                              ? "text-[var(--negative)]"
                              : line.level === "warn"
                              ? "text-[var(--sev-high)]"
                              : line.level === "success"
                              ? "text-[var(--positive)] font-medium"
                              : "text-[var(--text-primary)]"
                          }
                        >
                          {line.message}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </section>
            ) : (
              <div className="rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--bg-card)] p-10 text-center">
                <div className="mx-auto mb-3 flex h-10 w-10 items-center justify-center rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-raised)] text-[var(--text-muted)]">
                  <Server className="h-5 w-5" strokeWidth={1.5} />
                </div>
                <h3 className="text-sm font-medium text-[var(--text-primary)]">
                  No AWS scans yet
                </h3>
                <p className="mt-1.5 text-xs text-[var(--text-muted)] max-w-sm mx-auto leading-relaxed">
                  Select an AWS profile or paste IAM keys on the left, test STS identity, and start a read-only audit scan.
                </p>
              </div>
            )}

            {/* Recent Scan Jobs */}
            {jobs.length > 0 && (
              <section className="rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-5 ui-card-shadow space-y-3">
                <h3 className="text-xs font-medium text-[var(--text-muted)]">
                  Recent scan history
                </h3>
                <div className="space-y-1.5">
                  {jobs.map((j) => {
                    const isSelected = selectedJob?.id === j.id;
                    return (
                      <div
                        key={j.id}
                        className={`flex items-center justify-between gap-3 rounded-lg border px-3 py-2.5 text-xs ui-transition ${
                          isSelected
                            ? "border-[var(--accent)]/60 bg-[var(--accent-tint)]"
                            : "border-[var(--border-hairline)] bg-[var(--bg-deep)] hover:border-[var(--border-strong)]"
                        }`}
                      >
                        <button
                          type="button"
                          onClick={() => setSelectedJobId(j.id)}
                          className="flex-1 text-left min-w-0 cursor-pointer"
                        >
                          <div className="flex items-center gap-2">
                            <span className="font-medium text-[var(--text-primary)] truncate">
                              {j.project_name}
                            </span>
                            <span
                              className={`rounded border px-1.5 py-0.5 text-[11px] font-medium ${
                                STATUS_BADGES[j.status]
                              }`}
                            >
                              {STATUS_LABELS[j.status]}
                            </span>
                          </div>
                          <div className="mt-0.5 text-[11px] text-[var(--text-muted)] truncate tabular-nums">
                            {j.regions.join(", ")} · {j.findings_count} findings · {j.created_at.slice(0, 19).replace("T", " ")} UTC
                          </div>
                        </button>
                        {j.status !== "running" && j.status !== "queued" && (
                          <button
                            type="button"
                            onClick={() => handleDeleteJob(j.id)}
                            title="Remove from history"
                            aria-label="Remove from history"
                            className="flex h-7 w-7 items-center justify-center rounded-md text-[var(--text-muted)] hover:text-[var(--negative)] hover:bg-[var(--negative)]/10 ui-transition cursor-pointer"
                          >
                            <Trash2 className="h-3.5 w-3.5" strokeWidth={1.5} />
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              </section>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
