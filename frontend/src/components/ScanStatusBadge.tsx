import { AlertTriangle, CheckCircle2, Clock, Loader2, ShieldAlert, XCircle } from 'lucide-react';
import type { ScanStatus } from '../types/api';

const STATUS_META: Record<
  ScanStatus,
  { label: string; classes: string; icon: typeof CheckCircle2; spin?: boolean }
> = {
  QUEUED: {
    label: 'Queued',
    classes: 'border-sky-500/40 bg-sky-500/10 text-sky-300',
    icon: Clock,
  },
  SCANNING: {
    label: 'Scanning',
    classes: 'border-indigo-500/40 bg-indigo-500/10 text-indigo-300',
    icon: Loader2,
    spin: true,
  },
  CLEAN_BY_ENGINE: {
    label: 'Clean by Engine',
    classes: 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300',
    icon: CheckCircle2,
  },
  THREAT_DETECTED: {
    label: 'Threat Detected',
    classes: 'border-rose-500/50 bg-rose-500/15 text-rose-300',
    icon: ShieldAlert,
  },
  SCAN_ERROR: {
    label: 'Scan Error',
    classes: 'border-amber-500/50 bg-amber-500/15 text-amber-300',
    icon: AlertTriangle,
  },
  REJECTED: {
    label: 'Rejected',
    classes: 'border-slate-500/40 bg-slate-500/10 text-slate-300',
    icon: XCircle,
  },
};

export function ScanStatusBadge({ status }: { status: ScanStatus }) {
  const meta = STATUS_META[status] ?? STATUS_META.SCAN_ERROR;
  const Icon = meta.icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${meta.classes}`}
    >
      <Icon className={`h-3.5 w-3.5 ${meta.spin ? 'animate-spin' : ''}`} aria-hidden="true" />
      {meta.label}
    </span>
  );
}
