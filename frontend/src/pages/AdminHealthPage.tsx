import { useEffect, useState, type FormEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { RefreshCw, Trash2 } from 'lucide-react';
import { api, ApiClientError } from '../api/client';
import { EngineHealthPanel } from '../components/EngineHealthPanel';
import { ScanStatusBadge } from '../components/ScanStatusBadge';
import { useAuth } from '../hooks/authContext';
import { formatBytes } from '../utils/format';

export function AdminHealthPage() {
  const { user, refreshUser } = useAuth();
  const queryClient = useQueryClient();

  const [maxFileSizeBytes, setMaxFileSizeBytes] = useState('10485760');
  const [retentionDays, setRetentionDays] = useState('30');
  const [feedback, setFeedback] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const isAdmin = user?.role === 'ADMIN';

  const healthQuery = useQuery({
    queryKey: ['admin', 'health'],
    queryFn: () => api.getAdminHealth(),
    enabled: isAdmin,
    refetchInterval: 10_000,
  });

  const failedQuery = useQuery({
    queryKey: ['admin', 'failed-scans'],
    queryFn: () => api.listFailedScans(0, 20),
    enabled: isAdmin,
    refetchInterval: 10_000,
  });

  const settingsQuery = useQuery({
    queryKey: ['admin', 'settings'],
    queryFn: () => api.getAdminSettings(),
    enabled: isAdmin,
  });

  const auditQuery = useQuery({
    queryKey: ['admin', 'audit-events'],
    queryFn: () => api.listAuditEvents(0, 15),
    enabled: isAdmin,
  });

  useEffect(() => {
    if (settingsQuery.data) {
      setMaxFileSizeBytes(String(settingsQuery.data.maxFileSizeBytes));
      setRetentionDays(String(settingsQuery.data.retentionDays));
    }
  }, [settingsQuery.data]);

  const retryMutation = useMutation({
    mutationFn: (scanId: string) => api.retryScan(scanId),
    onSuccess: async () => {
      setFeedback('Failed scan re-queued for worker processing.');
      await queryClient.invalidateQueries({ queryKey: ['admin'] });
    },
    onError: (err) => {
      setErrorMsg(err instanceof ApiClientError ? err.message : 'Retry failed');
    },
  });

  const saveSettingsMutation = useMutation({
    mutationFn: () => api.updateAdminSettings(Number(maxFileSizeBytes), Number(retentionDays)),
    onSuccess: async () => {
      setErrorMsg(null);
      setFeedback('System retention and upload limit settings saved.');
      await queryClient.invalidateQueries({ queryKey: ['admin', 'settings'] });
      await refreshUser();
    },
    onError: (err) => {
      setFeedback(null);
      setErrorMsg(err instanceof ApiClientError ? err.message : 'Failed to save settings');
    },
  });

  const retentionMutation = useMutation({
    mutationFn: () => api.runRetentionCleanup(),
    onSuccess: async (res) => {
      setErrorMsg(null);
      setFeedback(`Retention cleanup finished: removed ${res.deletedFiles} expired file(s).`);
      await queryClient.invalidateQueries({ queryKey: ['admin'] });
    },
  });

  if (!isAdmin) {
    return (
      <div role="alert" className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-6 text-sm text-rose-200">
        Administrator privileges are required to view system health and settings.
      </div>
    );
  }

  const handleSaveSettings = (e: FormEvent) => {
    e.preventDefault();
    saveSettingsMutation.mutate();
  };

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Admin Operations &amp; Health</h1>
          <p className="mt-1 text-sm text-slate-400">
            Monitor ClamAV daemon availability, retry failed jobs, and configure retention policy.
          </p>
        </div>
        <button
          type="button"
          onClick={() => retentionMutation.mutate()}
          disabled={retentionMutation.isPending}
          className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-medium text-slate-200 hover:bg-slate-700"
        >
          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
          {retentionMutation.isPending ? 'Running Cleanup...' : 'Run Retention Cleanup'}
        </button>
      </div>

      {feedback && (
        <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 p-4 text-sm text-emerald-200">
          {feedback}
        </div>
      )}
      {errorMsg && (
        <div role="alert" className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-4 text-sm text-rose-200">
          {errorMsg}
        </div>
      )}

      {healthQuery.data && <EngineHealthPanel health={healthQuery.data} />}

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/80 p-5">
          <h2 className="text-base font-semibold text-white">Policy Settings</h2>
          <form onSubmit={handleSaveSettings} className="space-y-4">
            <div>
              <label htmlFor="max-bytes" className="block text-xs font-medium text-slate-300">
                Max Upload Size (bytes){' '}
                <span className="text-slate-500">
                  ({formatBytes(Number(maxFileSizeBytes) || 0)} — hard cap{' '}
                  {settingsQuery.data ? formatBytes(settingsQuery.data.maxHardFileSizeBytes) : '25 MB'})
                </span>
              </label>
              <input
                id="max-bytes"
                type="number"
                min={1024}
                value={maxFileSizeBytes}
                onChange={(e) => setMaxFileSizeBytes(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>

            <div>
              <label htmlFor="retention-days" className="block text-xs font-medium text-slate-300">
                Quarantine Retention Period (days)
              </label>
              <input
                id="retention-days"
                type="number"
                min={1}
                max={3650}
                value={retentionDays}
                onChange={(e) => setRetentionDays(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white"
              />
            </div>

            <button
              type="submit"
              disabled={saveSettingsMutation.isPending}
              className="rounded-lg bg-sky-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-sky-400 disabled:opacity-50"
            >
              {saveSettingsMutation.isPending ? 'Saving...' : 'Save Settings'}
            </button>
          </form>
        </section>

        <section className="space-y-4 rounded-xl border border-slate-800 bg-slate-900/80 p-5">
          <h2 className="text-base font-semibold text-white">Failed Scans ({failedQuery.data?.totalElements ?? 0})</h2>
          {(failedQuery.data?.items ?? []).length === 0 ? (
            <p className="text-sm text-slate-400">No failed scan jobs requiring attention.</p>
          ) : (
            <div className="space-y-3">
              {failedQuery.data?.items.map((job) => (
                <div
                  key={job.scanId}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-800 bg-slate-950/70 p-3"
                >
                  <div className="min-w-0">
                    <p className="truncate text-sm font-medium text-slate-100">{job.fileName}</p>
                    <p className="font-mono text-xs text-amber-300">
                      {job.errorCode ?? 'SCAN_ERROR'} — {job.errorMessage ?? 'Engine error'}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <ScanStatusBadge status={job.status} />
                    <button
                      type="button"
                      disabled={retryMutation.isPending}
                      onClick={() => retryMutation.mutate(job.scanId)}
                      className="inline-flex items-center gap-1 rounded-md border border-sky-500/40 bg-sky-500/15 px-2.5 py-1 text-xs font-medium text-sky-200 hover:bg-sky-500/25"
                    >
                      <RefreshCw className="h-3 w-3" aria-hidden="true" />
                      Retry
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>

      <section className="space-y-3 rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <h2 className="text-base font-semibold text-white">Recent Audit Trail</h2>
        <div className="overflow-x-auto">
          <table className="min-w-full divide-y divide-slate-800 text-left text-xs">
            <thead className="text-slate-400">
              <tr>
                <th className="py-2 pr-4 font-medium">Timestamp</th>
                <th className="py-2 pr-4 font-medium">Event</th>
                <th className="py-2 pr-4 font-medium">Actor</th>
                <th className="py-2 pr-4 font-medium">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {(auditQuery.data?.items ?? []).map((ev) => (
                <tr key={ev.id}>
                  <td className="py-2 pr-4 text-slate-400">{new Date(ev.createdAt).toLocaleString()}</td>
                  <td className="py-2 pr-4 font-mono text-sky-300">{ev.eventType}</td>
                  <td className="py-2 pr-4 font-mono text-slate-400">{ev.actorId ?? 'system'}</td>
                  <td className="py-2 pr-4 font-mono text-slate-300">{ev.details}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
