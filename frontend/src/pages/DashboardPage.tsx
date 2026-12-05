import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { AlertTriangle, CheckCircle2, FileScan, ShieldAlert, Upload } from 'lucide-react';
import { api } from '../api/client';
import { ScanHistoryTable } from '../components/ScanHistoryTable';
import { useAuth } from '../hooks/authContext';
import { formatBytes } from '../utils/format';

export function DashboardPage() {
  const { user } = useAuth();

  const summaryQuery = useQuery({
    queryKey: ['scans', 'summary'],
    queryFn: () => api.getScanSummary(),
    refetchInterval: 10_000,
  });

  const recentQuery = useQuery({
    queryKey: ['scans', 'recent'],
    queryFn: () => api.listScans({ page: 0, size: 8 }),
    refetchInterval: 10_000,
  });

  const summary = summaryQuery.data;

  const cards = [
    {
      label: 'Total Scans',
      value: summary?.totalScans ?? 0,
      icon: FileScan,
      accent: 'text-sky-400 bg-sky-500/10 border-sky-500/30',
    },
    {
      label: 'Clean by Engine',
      value: summary?.cleanByEngine ?? 0,
      icon: CheckCircle2,
      accent: 'text-emerald-400 bg-emerald-500/10 border-emerald-500/30',
    },
    {
      label: 'Threats Detected',
      value: summary?.threatsDetected ?? 0,
      icon: ShieldAlert,
      accent: 'text-rose-400 bg-rose-500/10 border-rose-500/30',
    },
    {
      label: 'Scan Errors',
      value: summary?.scanErrors ?? 0,
      icon: AlertTriangle,
      accent: 'text-amber-400 bg-amber-500/10 border-amber-500/30',
    },
  ];

  return (
    <div className="space-y-8">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Screening Dashboard</h1>
          <p className="mt-1 text-sm text-slate-400">
            Overview of quarantined submissions, engine verdicts, and active limits
            {user ? ` (max ${formatBytes(user.maxFileSizeBytes)}, ${user.retentionDays}-day retention)` : ''}.
          </p>
        </div>
        <Link
          to="/upload"
          className="inline-flex items-center gap-2 rounded-lg bg-sky-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition hover:bg-sky-400"
        >
          <Upload className="h-4 w-4" aria-hidden="true" />
          Upload File for Scan
        </Link>
      </div>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <div
              key={card.label}
              className="rounded-xl border border-slate-800 bg-slate-900/80 p-5"
            >
              <div className="flex items-center justify-between">
                <p className="text-xs font-medium uppercase tracking-wider text-slate-400">{card.label}</p>
                <span className={`rounded-lg border p-2 ${card.accent}`}>
                  <Icon className="h-4 w-4" aria-hidden="true" />
                </span>
              </div>
              <p className="mt-3 text-3xl font-bold text-white">
                {summaryQuery.isLoading ? '—' : card.value}
              </p>
            </div>
          );
        })}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/60 px-4 py-3 text-xs text-slate-300">
        <strong>Scope Notice:</strong> A <code className="text-emerald-300">CLEAN_BY_ENGINE</code> result
        indicates ClamAV found no known malware signature. It is one defensive layer and never a guarantee
        that a file is harmless.
      </div>

      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold text-white">Recent Scans</h2>
          <Link to="/scans" className="text-xs font-medium text-sky-400 hover:text-sky-300">
            View full history &rarr;
          </Link>
        </div>
        {recentQuery.isLoading ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
            Loading recent scans...
          </div>
        ) : recentQuery.isError ? (
          <div role="alert" className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-6 text-sm text-rose-200">
            Unable to load recent scans. Please refresh or check backend logs.
          </div>
        ) : (
          <ScanHistoryTable scans={recentQuery.data?.items ?? []} />
        )}
      </section>
    </div>
  );
}
