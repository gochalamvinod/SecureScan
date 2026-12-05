import { Link } from 'react-router-dom';
import { ExternalLink, Trash2 } from 'lucide-react';
import type { ScanDetail } from '../types/api';
import { formatBytes } from '../utils/format';
import { ScanStatusBadge } from './ScanStatusBadge';

interface ScanHistoryTableProps {
  scans: ScanDetail[];
  onDeleteFile?: (fileId: string) => void;
  deletingFileId?: string | null;
}

export function ScanHistoryTable({ scans, onDeleteFile, deletingFileId }: ScanHistoryTableProps) {
  if (scans.length === 0) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-10 text-center text-sm text-slate-400">
        No scans found matching your filter criteria.
      </div>
    );
  }

  return (
    <div className="overflow-x-auto rounded-xl border border-slate-800 bg-slate-900/70">
      <table className="min-w-full divide-y divide-slate-800 text-left text-sm">
        <thead className="bg-slate-900/90 text-xs uppercase tracking-wider text-slate-400">
          <tr>
            <th className="px-4 py-3 font-medium">File</th>
            <th className="px-4 py-3 font-medium">SHA-256</th>
            <th className="px-4 py-3 font-medium">Size</th>
            <th className="px-4 py-3 font-medium">Status</th>
            <th className="px-4 py-3 font-medium">Submitted</th>
            <th className="px-4 py-3 text-right font-medium">Actions</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-slate-800/80">
          {scans.map((scan) => (
            <tr key={scan.scanId} className="transition hover:bg-slate-800/40">
              <td className="max-w-xs truncate px-4 py-3 font-medium text-slate-100">
                <Link to={`/scans/${scan.scanId}`} className="hover:text-sky-400 hover:underline">
                  {scan.fileName}
                </Link>
              </td>
              <td className="px-4 py-3 font-mono text-xs text-slate-400">
                {scan.sha256.slice(0, 14)}...
              </td>
              <td className="px-4 py-3 text-xs text-slate-300">{formatBytes(scan.sizeBytes)}</td>
              <td className="px-4 py-3">
                <ScanStatusBadge status={scan.status} />
              </td>
              <td className="px-4 py-3 text-xs text-slate-400">
                {new Date(scan.createdAt).toLocaleString()}
              </td>
              <td className="px-4 py-3 text-right">
                <div className="inline-flex items-center gap-2">
                  <Link
                    to={`/scans/${scan.scanId}`}
                    className="inline-flex items-center gap-1 rounded-md border border-slate-700 px-2.5 py-1 text-xs text-slate-200 hover:bg-slate-800"
                  >
                    Details
                    <ExternalLink className="h-3 w-3" aria-hidden="true" />
                  </Link>
                  {onDeleteFile && (
                    <button
                      type="button"
                      disabled={deletingFileId === scan.fileId}
                      onClick={() => onDeleteFile(scan.fileId)}
                      aria-label={`Delete ${scan.fileName}`}
                      className="rounded-md border border-rose-500/30 p-1.5 text-rose-400 transition hover:bg-rose-500/15 disabled:opacity-40"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                    </button>
                  )}
                </div>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
