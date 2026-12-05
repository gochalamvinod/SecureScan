import { formatBytes } from '../utils/format';

interface UploadProgressProps {
  fileName: string;
  fileSize: number;
  percent: number;
}

export function UploadProgress({ fileName, fileSize, percent }: UploadProgressProps) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/90 p-5">
      <div className="flex items-center justify-between text-sm">
        <div className="min-w-0">
          <p className="truncate font-medium text-slate-100">{fileName}</p>
          <p className="text-xs text-slate-400">{formatBytes(fileSize)}</p>
        </div>
        <span className="font-mono text-sm font-semibold text-sky-400">{percent}%</span>
      </div>
      <div
        role="progressbar"
        aria-valuenow={percent}
        aria-valuemin={0}
        aria-valuemax={100}
        className="mt-3 h-2 w-full overflow-hidden rounded-full bg-slate-800"
      >
        <div
          className="h-full rounded-full bg-sky-500 transition-all duration-150"
          style={{ width: `${percent}%` }}
        />
      </div>
      <p className="mt-2 text-xs text-slate-400">
        Streaming bytes directly to quarantine and computing SHA-256 fingerprint...
      </p>
    </div>
  );
}
