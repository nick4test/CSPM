import React, { Component, useCallback, useEffect, useState } from "react";
import {
  apiFetch,
  clearTokens,
  getStoredTokens,
  jwtClaims,
  refreshSession,
  setSessionDeadHandler,
} from "./lib/api";
import { metaToReportData, transformLocalReport } from "./lib/reportParser";
import type {
  LocalProject,
  ProjectInfo,
  ReportData,
  UserInfo,
  ViewName,
} from "./types";
import { AuthGate } from "./components/AuthGate";
import { TopBar } from "./components/TopBar";
import { UploadModal } from "./components/UploadModal";
import { OverviewView } from "./components/OverviewView";
import { GraphView, type JumpRequest } from "./components/GraphView";
import { FindingsView } from "./components/FindingsView";
import { ProjectsView } from "./components/ProjectsView";
import { SettingsView } from "./components/SettingsView";
import { AccountView } from "./components/AccountView";
import { ScanView } from "./components/ScanView";

class ErrorBoundary extends Component<
  { children: React.ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null };
  static getDerivedStateFromError(error: Error) {
    return { error };
  }
  render() {
    if (this.state.error) {
      return (
        <div className="flex h-screen items-center justify-center bg-[var(--bg-page)] p-6 text-[var(--text-primary)]">
          <div className="max-w-md w-full rounded-xl border border-[var(--border-hairline)] bg-[var(--bg-card)] p-6 space-y-3 ui-popover-shadow">
            <h2 className="text-base font-medium text-[var(--negative)]">Interface error</h2>
            <p className="text-xs text-[var(--text-secondary)] font-mono break-words">
              {this.state.error.message}
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="rounded-lg bg-[var(--btn-primary-bg)] px-4 py-2 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] ui-transition cursor-pointer"
            >
              Reload application
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}

export function App() {
  const [dark, setDark] = useState<boolean>(() => {
    const saved = localStorage.getItem("cspm.theme");
    return saved ? saved === "dark" : true;
  });

  const [view, setView] = useState<ViewName>("overview");
  const [authRequired, setAuthRequired] = useState(false);
  const [authError, setAuthError] = useState("");
  const [user, setUser] = useState<UserInfo | null>(null);

  const [apiMode, setApiMode] = useState(false);
  const [projects, setProjects] = useState<ProjectInfo[]>([]);
  const [activeProjectId, setActiveProjectId] = useState("");
  const [localProjects, setLocalProjects] = useState<LocalProject[]>([]);
  const [activeLocalId, setActiveLocalId] = useState("");
  const [data, setData] = useState<ReportData | null>(null);

  const [uploadOpen, setUploadOpen] = useState(false);
  const [uploadInitialFile, setUploadInitialFile] = useState<File | null>(null);
  const [toastMsg, setToastMsg] = useState("");
  const [jumpRequest, setJumpRequest] = useState<JumpRequest | null>(null);
  const [findingsQuery] = useState("");
  const [activeScanCount, setActiveScanCount] = useState(0);

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
    localStorage.setItem("cspm.theme", dark ? "dark" : "light");
  }, [dark]);

  const toast = useCallback((msg: string) => {
    setToastMsg(msg);
    setTimeout(() => setToastMsg((cur) => (cur === msg ? "" : cur)), 3000);
  }, []);

  useEffect(() => {
    setSessionDeadHandler((msg) => {
      setUser(null);
      setApiMode(false);
      setAuthError(msg);
      setAuthRequired(true);
    });
  }, []);

  const boot = useCallback(async (projectId?: string) => {
    try {
      const me = await apiFetch<{ user: UserInfo; projects: ProjectInfo[] }>("/auth/me");
      setUser(me.user);
      setProjects(me.projects || []);
      setAuthRequired(false);
      setAuthError("");

      const meta = await apiFetch<Record<string, unknown>>("/meta", {
        params: projectId ? { project: projectId } : {},
      });
      setProjects((meta.projects as ProjectInfo[]) || me.projects || []);
      if (meta.available) {
        setApiMode(true);
        setActiveProjectId(String(meta.project_id || ""));
        setActiveLocalId("");
        setData(metaToReportData(meta));
      } else {
        setApiMode(true);
        setActiveProjectId("");
        setData(null);
      }
    } catch (err) {
      const status = (err as { status?: number })?.status;
      if (status === 401) {
        setAuthRequired(true);
        return;
      }
      // Offline / standalone fallback: try cde.json
      try {
        const res = await fetch("/cde.json");
        if (!res.ok) throw new Error("No cde.json");
        const raw = await res.json();
        const parsed = transformLocalReport(raw, "cde.json");
        const lid = "local-cde";
        setLocalProjects([{ id: lid, name: "cde.json", profile: parsed.profile, findings: parsed.totals.total, raw }]);
        setActiveLocalId(lid);
        setApiMode(false);
        setData(parsed);
      } catch {
        setAuthRequired(true);
      }
    }
  }, []);

  useEffect(() => {
    boot();
  }, [boot]);

  // Proactive JWT refresh watchdog
  useEffect(() => {
    const check = () => {
      const { access } = getStoredTokens();
      if (!access) return;
      const claims = jwtClaims(access);
      if (claims?.exp && claims.exp * 1000 - Date.now() < 30_000) {
        refreshSession().catch(() => {});
      }
    };
    const id = setInterval(check, 60_000);
    window.addEventListener("focus", check);
    return () => {
      clearInterval(id);
      window.removeEventListener("focus", check);
    };
  }, []);

  const handleSelectServerProject = async (id: string) => {
    try {
      await apiFetch(`/projects/${encodeURIComponent(id)}/select`, { method: "POST" });
      await boot(id);
      toast(`Switched to project: ${id}`);
    } catch (e) {
      toast(e instanceof Error ? e.message : "Failed to switch project");
    }
  };

  const handleSelectLocalProject = (id: string) => {
    const lp = localProjects.find((x) => x.id === id);
    if (!lp) return;
    setApiMode(false);
    setActiveLocalId(id);
    setData(transformLocalReport(lp.raw, lp.name));
    toast(`Switched to local preview: ${lp.name}`);
  };

  const handleUploadServer = async (file: File, projectName: string, replaceActive: boolean) => {
    const params: Record<string, string> = {};
    if (projectName) params.name = projectName;
    if (replaceActive && activeProjectId) params.project_id = activeProjectId;

    const res = await apiFetch<{ meta: { id: string; name: string; findings: number } }>("/projects", {
      method: "POST",
      raw: file,
      filename: file.name,
      projectName,
      params,
    });
    await boot(res.meta.id);
    toast(`Uploaded "${res.meta.name}" (${res.meta.findings} findings)`);
  };

  const handleLoadLocal = async (file: File, projectName: string) => {
    const text = (await file.text()).replace(/^\uFEFF/, "");
    if (text.startsWith("PK")) {
      throw new Error("This file is a ZIP/Excel archive (.xlsx), not UTF-8 JSON.");
    }
    const raw = JSON.parse(text);
    const parsed = transformLocalReport(raw, projectName);
    const lid = `local-${Date.now()}`;
    setLocalProjects((prev) => [
      { id: lid, name: projectName, profile: parsed.profile, findings: parsed.totals.total, raw },
      ...prev.filter((x) => x.name !== projectName),
    ]);
    setApiMode(false);
    setActiveLocalId(lid);
    setData(parsed);
    toast(`Previewing local JSON: ${projectName}`);
  };

  const handleRenameProject = async (id: string, currentName: string) => {
    const next = prompt("Rename project:", currentName);
    if (!next?.trim()) return;
    try {
      await apiFetch(`/projects/${encodeURIComponent(id)}`, {
        method: "PATCH",
        json: { name: next.trim() },
      });
      await boot(activeProjectId || undefined);
      toast("Project renamed");
    } catch (e) {
      toast(e instanceof Error ? e.message : "Rename failed");
    }
  };

  const handleDownloadProject = async (id: string) => {
    const { access } = getStoredTokens();
    const res = await fetch(`/api/projects/${encodeURIComponent(id)}/download`, {
      headers: access ? { Authorization: `Bearer ${access}` } : {},
    });
    if (!res.ok) {
      toast("Download failed");
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${id}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 2000);
  };

  const handleDeleteProject = async (id: string, name: string) => {
    if (!confirm(`Delete project "${name}"? Other projects are kept.`)) return;
    try {
      await apiFetch(`/projects/${encodeURIComponent(id)}`, { method: "DELETE" });
      await boot();
      toast(`Deleted ${name}`);
    } catch (e) {
      toast(e instanceof Error ? e.message : "Delete failed");
    }
  };

  const handleLogout = async () => {
    try {
      await apiFetch("/auth/logout", { method: "POST" });
    } catch {
      // ignore
    }
    clearTokens();
    setUser(null);
    setApiMode(false);
    setData(null);
    setAuthRequired(true);
  };

  const jumpToGraph = (opts: Omit<JumpRequest, "seq">) => {
    setView("graph");
    setJumpRequest({ ...opts, seq: Date.now() });
  };

  return (
    <ErrorBoundary>
    <div className="flex h-screen flex-col bg-[var(--bg-page)] text-[var(--text-primary)] overflow-hidden">
      <TopBar
        view={view}
        onViewChange={setView}
        projects={projects}
        localProjects={localProjects}
        activeProjectId={activeProjectId}
        activeLocalId={activeLocalId}
        apiMode={apiMode}
        totals={data?.totals || null}
        user={user}
        dark={dark}
        onToggleTheme={() => setDark((d) => !d)}
        onSelectServerProject={handleSelectServerProject}
        onSelectLocalProject={handleSelectLocalProject}
        onOpenUpload={() => { setUploadInitialFile(null); setUploadOpen(true); }}
        onLogout={handleLogout}
        activeScanCount={activeScanCount}
      />

      {view === "overview" && (
        <OverviewView
          data={data}
          apiMode={apiMode}
          onNavigate={setView}
          onJumpToDomain={(domain) => jumpToGraph({ domain })}
          onJumpToCheck={(checkId, domain) => jumpToGraph({ checkId, domain })}
          onOpenUpload={() => { setUploadInitialFile(null); setUploadOpen(true); }}
        />
      )}

      {view === "graph" && (
        <GraphView
          data={data}
          apiMode={apiMode}
          dark={dark}
          projects={projects}
          jumpRequest={jumpRequest}
          onSelectServerProject={handleSelectServerProject}
          onOpenUpload={(file) => { setUploadInitialFile(file || null); setUploadOpen(true); }}
          onToast={toast}
        />
      )}

      {view === "findings" && (
        <FindingsView
          data={data}
          apiMode={apiMode}
          externalQuery={findingsQuery}
          onJumpToCheck={(checkId, domain, findingId) =>
            jumpToGraph({ checkId, domain, findingId })
          }
        />
      )}

      {view === "projects" && (
        <ProjectsView
          projects={projects}
          localProjects={localProjects}
          activeProjectId={activeProjectId}
          activeLocalId={activeLocalId}
          apiMode={apiMode}
          onSelectServer={(id) => { handleSelectServerProject(id); }}
          onSelectLocal={handleSelectLocalProject}
          onRename={handleRenameProject}
          onDownload={handleDownloadProject}
          onDelete={handleDeleteProject}
          onOpenUpload={() => { setUploadInitialFile(null); setUploadOpen(true); }}
          onOpenScan={() => setView("scan")}
          onOpenGraph={() => setView("graph")}
        />
      )}

      {view === "scan" && (
        <ScanView
          isAuthenticated={!!user}
          onScanCompleted={async (projectId, shouldActivate) => {
            await boot(shouldActivate && projectId ? projectId : undefined);
          }}
          onNavigate={setView}
          onActiveCountChange={setActiveScanCount}
          onToast={toast}
        />
      )}

      {view === "settings" && <SettingsView />}

      {view === "account" && (
        <AccountView
          user={user}
          projects={projects}
          activeProjectId={activeProjectId}
          onNavigate={setView}
          onLogout={handleLogout}
        />
      )}

      <UploadModal
        open={uploadOpen}
        initialFile={uploadInitialFile}
        hasActiveServerProject={projects.length > 0}
        isAuthenticated={!!user}
        onClose={() => setUploadOpen(false)}
        onUploadServer={handleUploadServer}
        onLoadLocal={handleLoadLocal}
      />

      {authRequired && (
        <AuthGate
          initialError={authError}
          onAuthenticated={() => boot()}
        />
      )}

      {toastMsg && (
        <div className="fixed bottom-6 right-6 z-50 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-card)] px-4 py-2.5 text-xs font-medium text-[var(--text-primary)] ui-popover-shadow animate-ui-enter">
          {toastMsg}
        </div>
      )}
    </div>
    </ErrorBoundary>
  );
}

export default App;
