import { Activity, Cpu, Database, HardDrive, Shield } from 'lucide-react';
import type { AdminHealth } from '../types/api';
import { formatBytes } from '../utils/format';

export function EngineHealthPanel({ health }: { health: AdminHealth }) {
  const overallBadge =
    health.overallStatus === 'UP'
      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
      : health.overallStatus === 'DEGRADED'
        ? 'border-amber-500/40 bg-amber-500/10 text-amber-300'
        : 'border-rose-500/40 bg-rose-500/10 text-rose-300';

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-800 bg-slate-900/80 p-5">
        <div className="flex items-center gap-3">
          <Activity className="h-5 w-5 text-sky-400" aria-hidden="true" />
          <div>
            <h2 className="text-base font-semibold text-slate-100">System Component Health</h2>
            <p className="text-xs text-slate-400">
              Last checked {new Date(health.checkedAt).toLocaleTimeString()}
            </p>
          </div>
        </div>
        <span className={`rounded-full border px-3 py-1 text-xs font-semibold ${overallBadge}`}>
          {health.overallStatus}
        </span>
      </div>

      <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-2 text-sm font-medium text-slate-200">
              <Database className="h-4 w-4 text-sky-400" aria-hidden="true" />
              PostgreSQL
            </span>
            <span className={`text-xs font-semibold ${health.database.healthy ? 'text-emerald-400' : 'text-rose-400'}`}>
              {health.database.healthy ? 'UP' : 'DOWN'}
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">{health.database.message}</p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-2 text-sm font-medium text-slate-200">
              <Shield className="h-4 w-4 text-sky-400" aria-hidden="true" />
              {health.scanner.engineName}
            </span>
            <span
              className={`text-xs font-semibold ${
                !health.scanner.available
                  ? 'text-rose-400'
                  : health.scanner.signatureStale
                    ? 'text-amber-400'
                    : 'text-emerald-400'
              }`}
            >
              {!health.scanner.available ? 'DOWN' : health.scanner.signatureStale ? 'STALE' : 'UP'}
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">{health.scanner.message}</p>
          {health.scanner.engineVersion && (
            <p className="mt-1 font-mono text-[11px] text-slate-500">
              Engine {health.scanner.engineVersion} · Sig {health.scanner.signatureVersion ?? 'N/A'}
            </p>
          )}
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-2 text-sm font-medium text-slate-200">
              <HardDrive className="h-4 w-4 text-sky-400" aria-hidden="true" />
              Quarantine Volume
            </span>
            <span className={`text-xs font-semibold ${health.storage.healthy ? 'text-emerald-400' : 'text-rose-400'}`}>
              {health.storage.healthy ? 'UP' : 'DOWN'}
            </span>
          </div>
          <p className="mt-2 text-xs text-slate-400">{health.storage.message}</p>
          <p className="mt-1 font-mono text-[11px] text-slate-500">
            Free: {formatBytes(health.storage.usableSpaceBytes)}
          </p>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <div className="flex items-center justify-between">
            <span className="flex items-center gap-2 text-sm font-medium text-slate-200">
              <Cpu className="h-4 w-4 text-sky-400" aria-hidden="true" />
              Worker Pool
            </span>
            <span className="text-xs font-semibold text-sky-400">BOUNDED</span>
          </div>
          <p className="mt-2 text-xs text-slate-400">
            Active: {health.worker.activeThreads} / {health.worker.maxPoolSize}
          </p>
          <p className="mt-1 font-mono text-[11px] text-slate-500">
            Queued tasks: {health.worker.queuedTasks} · Pool: {health.worker.poolSize}
          </p>
        </div>
      </div>
    </div>
  );
}
