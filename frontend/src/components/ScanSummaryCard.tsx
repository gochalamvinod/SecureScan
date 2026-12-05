import { useState } from 'react';
import { Check, Copy, Download, Trash2 } from 'lucide-react';
import type { ScanDetail } from '../types/api';
import { formatBytes } from '../utils/format';
import { ScanStatusBadge } from './ScanStatusBadge';
import { ThreatDetails } from './ThreatDetails';

interface ScanSummaryCardProps {
  scan: ScanDetail;
  onDownloadReport?: () => void;
  onDeleteFile?: () => void;
  isDeleting?: boolean;
}

export function ScanSummaryCard({
  scan,
  onDownloadReport,
  onDeleteFile,
  isDeleting,
}: ScanSummaryCardProps) {
  const [copied, setCopied] = useState(false);

  const copyHash = async () => {
    await navigator.clipboard.writeText(scan.sha256);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  return (
    <div className="space-y-5 rounded-xl border border-slate-800 bg-slate-900/80 p-6">
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-5">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">Scan Report</p>
          <h2 className="mt-1 truncate text-xl font-semibold text-slate-50">{scan.fileName}</h2>
          <p className="mt-1 font-mono text-xs text-slate-400">Scan ID: {scan.scanId}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <ScanStatusBadge status={scan.status} />
          {onDownloadReport && (
            <button
              type="button"
              onClick={onDownloadReport}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:bg-slate-700"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              JSON Report
            </button>
          )}
          {onDeleteFile && (
            <button
              type="button"
              disabled={isDeleting}
              onClick={onDeleteFile}
              className="inline-flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300 transition hover:bg-rose-500/20 disabled:opacity-50"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              {isDeleting ? 'Deleting...' : 'Delete File'}
            </button>
          )}
        </div>
      </div>

      <ThreatDetails scan={scan} />

      <dl className="grid grid-cols-1 gap-4 text-sm sm:grid-cols-2 lg:grid-cols-3">
        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">File Size</dt>
          <dd className="mt-1 font-medium text-slate-100">
            {formatBytes(scan.sizeBytes)} <span className="text-xs text-slate-500">({scan.sizeBytes} bytes)</span>
          </dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">Detected Type</dt>
          <dd className="mt-1 font-mono text-xs text-slate-200">{scan.detectedContentType ?? 'unknown'}</dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">Verdict</dt>
          <dd className="mt-1 font-mono text-xs text-slate-200">{scan.verdict ?? 'PENDING'}</dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5 sm:col-span-2 lg:col-span-3">
          <dt className="flex items-center justify-between text-xs text-slate-400">
            <span>SHA-256 Digest</span>
            <button
              type="button"
              onClick={copyHash}
              className="inline-flex items-center gap-1 text-sky-400 hover:text-sky-300"
            >
              {copied ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
              {copied ? 'Copied' : 'Copy'}
            </button>
          </dt>
          <dd className="mt-1 break-all font-mono text-xs text-slate-200">{scan.sha256}</dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">Scanner Engine</dt>
          <dd className="mt-1 text-slate-100">
            {scan.engine ?? 'Awaiting worker'}{' '}
            {scan.engineVersion && <span className="font-mono text-xs text-slate-400">v{scan.engineVersion}</span>}
          </dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">Signature Database</dt>
          <dd className="mt-1 font-mono text-xs text-slate-200">{scan.signatureVersion ?? 'N/A'}</dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">Duration &amp; Attempts</dt>
          <dd className="mt-1 text-slate-200">
            {scan.durationMs != null ? `${scan.durationMs} ms` : '—'} · {scan.attemptCount} attempt(s)
          </dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">Submitted At</dt>
          <dd className="mt-1 text-xs text-slate-300">{new Date(scan.createdAt).toLocaleString()}</dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">Completed At</dt>
          <dd className="mt-1 text-xs text-slate-300">
            {scan.scannedAt ? new Date(scan.scannedAt).toLocaleString() : 'Pending'}
          </dd>
        </div>

        <div className="rounded-lg border border-slate-800/80 bg-slate-950/60 p-3.5">
          <dt className="text-xs text-slate-400">Retention Expires</dt>
          <dd className="mt-1 text-xs text-slate-300">
            {scan.expiresAt ? new Date(scan.expiresAt).toLocaleDateString() : 'N/A'}
          </dd>
        </div>
      </dl>
    </div>
  );
}
