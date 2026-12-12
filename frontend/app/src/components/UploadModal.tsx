import React, { useEffect, useState } from "react";
import { Upload, X, FileJson, Loader2, FolderPlus } from "lucide-react";

interface Props {
  open: boolean;
  initialFile?: File | null;
  hasActiveServerProject: boolean;
  isAuthenticated: boolean;
  onClose: () => void;
  onUploadServer: (file: File, projectName: string, replaceActive: boolean) => Promise<void>;
  onLoadLocal: (file: File, projectName: string) => Promise<void>;
}

export const UploadModal: React.FC<Props> = ({
  open,
  initialFile = null,
  hasActiveServerProject,
  isAuthenticated,
  onClose,
  onUploadServer,
  onLoadLocal,
}) => {
  const [file, setFile] = useState<File | null>(initialFile);
  const [projectName, setProjectName] = useState("");
  const [replaceActive, setReplaceActive] = useState(false);
  const [localOnly, setLocalOnly] = useState(!isAuthenticated);
  const [dragOver, setDragOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (open) {
      setFile(initialFile);
      setProjectName(initialFile ? initialFile.name.replace(/\.json$/i, "") : "");
      setReplaceActive(false);
      setLocalOnly(!isAuthenticated);
      setError("");
    }
  }, [open, initialFile, isAuthenticated]);

  if (!open) return null;

  const pickFile = (f: File | null) => {
    setFile(f);
    setError("");
    if (f && !projectName.trim()) {
      setProjectName(f.name.replace(/\.json$/i, ""));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) {
      setError("Select a .json audit report file");
      return;
    }
    if (file.size > 64 * 1024 * 1024) {
      setError("File exceeds the 64 MB maximum upload size");
      return;
    }
    const name = projectName.trim() || file.name.replace(/\.json$/i, "") || "project";
    setBusy(true);
    setError("");
    try {
      if (localOnly || !isAuthenticated) {
        await onLoadLocal(file, name);
      } else {
        await onUploadServer(file, name, replaceActive);
      }
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load JSON file");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4"
      onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
    >
      <div className="w-full max-w-lg rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-card)] ui-popover-shadow overflow-hidden animate-ui-enter">
        <div className="flex items-center justify-between border-b border-[var(--border-hairline)] px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[var(--border-hairline)] bg-[var(--bg-raised)] text-[var(--text-secondary)]">
              <FolderPlus className="h-4 w-4" strokeWidth={1.5} />
            </div>
            <div>
              <h2 className="text-sm font-medium text-[var(--text-primary)]">
                Add or preview project JSON
              </h2>
              <p className="text-xs text-[var(--text-muted)]">
                Store AWS audit reports and switch between them
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close"
            className="flex h-8 w-8 items-center justify-center rounded-lg text-[var(--text-muted)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
          >
            <X className="h-4 w-4" strokeWidth={1.5} />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <label
            onDragOver={(e) => { e.preventDefault(); setDragOver(true); }}
            onDragLeave={() => setDragOver(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragOver(false);
              if (e.dataTransfer.files?.[0]) pickFile(e.dataTransfer.files[0]);
            }}
            className={`flex flex-col items-center justify-center rounded-xl border border-dashed px-6 py-8 text-center ui-transition cursor-pointer ${
              dragOver
                ? "border-[var(--accent)] bg-[var(--accent-tint)]"
                : "border-[var(--border-strong)] hover:border-[var(--text-muted)] bg-[var(--bg-deep)]"
            }`}
          >
            <input
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={(e) => pickFile(e.target.files?.[0] || null)}
            />
            {file ? (
              <>
                <FileJson className="h-7 w-7 text-[var(--positive)] mb-2" strokeWidth={1.5} />
                <p className="text-sm font-medium text-[var(--text-primary)]">
                  {file.name}
                </p>
                <p className="text-xs text-[var(--text-muted)] mt-1 tabular-nums">
                  {(file.size / 1024).toFixed(1)} KB · click or drop to replace
                </p>
              </>
            ) : (
              <>
                <Upload className="h-7 w-7 text-[var(--text-muted)] mb-2" strokeWidth={1.5} />
                <p className="text-sm font-medium text-[var(--text-primary)]">
                  Drop an AWS audit JSON file, or click to browse
                </p>
                <p className="text-xs text-[var(--text-muted)] mt-1">
                  Standard CSPM JSON reports up to 64 MB
                </p>
              </>
            )}
          </label>

          <div>
            <label className="block text-xs font-medium text-[var(--text-secondary)] mb-1.5">
              Project name
            </label>
            <input
              type="text"
              value={projectName}
              onChange={(e) => setProjectName(e.target.value)}
              maxLength={120}
              placeholder="pluspay-prod or staging-aws"
              className="w-full h-9 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-deep)] px-3 text-sm text-[var(--text-primary)] placeholder-[var(--text-muted)] focus:border-[var(--accent)] focus:outline-none ui-transition"
            />
          </div>

          {isAuthenticated && (
            <div className="space-y-2 pt-1">
              {hasActiveServerProject && !localOnly && (
                <label className="flex items-center gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={replaceActive}
                    onChange={(e) => setReplaceActive(e.target.checked)}
                    className="h-4 w-4 rounded accent-[var(--accent)]"
                  />
                  Replace active project instead of creating a new one
                </label>
              )}
              <label className="flex items-center gap-2.5 text-xs text-[var(--text-secondary)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={localOnly}
                  onChange={(e) => setLocalOnly(e.target.checked)}
                  className="h-4 w-4 rounded accent-[var(--accent)]"
                />
                Preview locally in browser only
              </label>
            </div>
          )}

          {error && (
            <div className="rounded-lg border border-[var(--negative)]/30 bg-[var(--negative)]/10 px-3 py-2 text-xs text-[var(--negative)]">
              {error}
            </div>
          )}

          <div className="flex items-center justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              className="h-9 rounded-lg border border-[var(--border-strong)] px-4 text-xs font-medium text-[var(--text-secondary)] hover:bg-[var(--bg-raised)] hover:text-[var(--text-primary)] ui-transition cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="flex h-9 items-center gap-1.5 rounded-lg bg-[var(--btn-primary-bg)] px-4 text-xs font-medium text-[var(--btn-primary-text)] hover:bg-[var(--btn-primary-hover)] disabled:opacity-50 ui-transition cursor-pointer"
            >
              {busy && <Loader2 className="h-3.5 w-3.5 animate-spin" strokeWidth={1.5} />}
              {localOnly || !isAuthenticated ? "Preview JSON" : "Upload and activate"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
