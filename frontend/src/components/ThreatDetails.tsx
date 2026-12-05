import { AlertTriangle, Info, ShieldAlert } from 'lucide-react';
import type { ScanDetail } from '../types/api';

export function ThreatDetails({ scan }: { scan: ScanDetail }) {
  if (scan.status === 'THREAT_DETECTED') {
    return (
      <div
        role="alert"
        className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-200"
      >
        <div className="flex items-start gap-3">
          <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0 text-rose-400" aria-hidden="true" />
          <div>
            <p className="font-semibold text-rose-100">
              Detection Reported: <span className="font-mono">{scan.threatName ?? 'UnknownThreat'}</span>
            </p>
            <p className="mt-1 text-xs text-rose-200/80">{scan.disclaimer}</p>
          </div>
        </div>
      </div>
    );
  }

  if (scan.status === 'SCAN_ERROR' || scan.status === 'REJECTED') {
    return (
      <div
        role="alert"
        className="rounded-xl border border-amber-500/40 bg-amber-950/30 p-4 text-sm text-amber-200"
      >
        <div className="flex items-start gap-3">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-amber-400" aria-hidden="true" />
          <div>
            <p className="font-semibold text-amber-100">
              Scan Did Not Complete ({scan.errorCode ?? scan.status})
            </p>
            {scan.errorMessage && <p className="mt-1 text-xs text-amber-200/90">{scan.errorMessage}</p>}
            <p className="mt-1.5 text-xs font-medium text-amber-300">{scan.disclaimer}</p>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 text-xs text-slate-300">
      <div className="flex items-start gap-2.5">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-sky-400" aria-hidden="true" />
        <p>{scan.disclaimer}</p>
      </div>
    </div>
  );
}
