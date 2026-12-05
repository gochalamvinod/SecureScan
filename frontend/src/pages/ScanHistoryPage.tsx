import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Search } from 'lucide-react';
import { api } from '../api/client';
import { ScanHistoryTable } from '../components/ScanHistoryTable';
import type { ScanStatus } from '../types/api';

const STATUS_FILTERS: { label: string; value: ScanStatus | '' }[] = [
  { label: 'All Statuses', value: '' },
  { label: 'Queued', value: 'QUEUED' },
  { label: 'Scanning', value: 'SCANNING' },
  { label: 'Clean by Engine', value: 'CLEAN_BY_ENGINE' },
  { label: 'Threat Detected', value: 'THREAT_DETECTED' },
  { label: 'Scan Error', value: 'SCAN_ERROR' },
];

export function ScanHistoryPage() {
  const queryClient = useQueryClient();
  const [page, setPage] = useState(0);
  const [status, setStatus] = useState<ScanStatus | ''>('');
  const [search, setSearch] = useState('');

  const historyQuery = useQuery({
    queryKey: ['scans', 'list', { page, status, search }],
    queryFn: () => api.listScans({ page, size: 15, status, search }),
    refetchInterval: 8000,
  });

  const deleteMutation = useMutation({
    mutationFn: (fileId: string) => api.deleteFile(fileId),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['scans'] });
    },
  });

  const data = historyQuery.data;

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Scan History</h1>
        <p className="mt-1 text-sm text-slate-400">
          Inspect historical verdicts, SHA-256 digests, and remove quarantined submissions.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative min-w-[240px] flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-slate-500" />
          <input
            type="search"
            aria-label="Search scans by filename or SHA-256"
            placeholder="Filter by filename or SHA-256..."
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(0);
            }}
            className="w-full rounded-lg border border-slate-800 bg-slate-900 py-2 pl-9 pr-3 text-sm text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by scan status"
          value={status}
          onChange={(e) => {
            setStatus(e.target.value as ScanStatus | '');
            setPage(0);
          }}
          className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-sm text-slate-100 focus:border-sky-500 focus:outline-none"
        >
          {STATUS_FILTERS.map((opt) => (
            <option key={opt.label} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>
      </div>

      {historyQuery.isLoading ? (
        <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
          Loading scan history...
        </div>
      ) : historyQuery.isError ? (
        <div role="alert" className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-6 text-sm text-rose-200">
          Unable to load scan history. Please refresh or check backend logs.
        </div>
      ) : (
        <ScanHistoryTable
          scans={data?.items ?? []}
          onDeleteFile={(fileId) => deleteMutation.mutate(fileId)}
          deletingFileId={deleteMutation.isPending ? (deleteMutation.variables ?? null) : null}
        />
      )}

      {data && data.totalPages > 1 && (
        <div className="flex items-center justify-between text-xs text-slate-400">
          <span>
            Page {data.page + 1} of {data.totalPages} ({data.totalElements} scans)
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={page <= 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
              className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-slate-200 disabled:opacity-40"
            >
              Previous
            </button>
            <button
              type="button"
              disabled={page + 1 >= data.totalPages}
              onClick={() => setPage((p) => p + 1)}
              className="rounded-lg border border-slate-800 bg-slate-900 px-3 py-1.5 text-slate-200 disabled:opacity-40"
            >
              Next
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
