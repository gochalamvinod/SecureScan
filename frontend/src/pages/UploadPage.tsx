import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowRight, RotateCcw } from 'lucide-react';
import { api, ApiClientError } from '../api/client';
import { FileDropzone } from '../components/FileDropzone';
import { formatBytes } from '../utils/format';
import { UploadProgress } from '../components/UploadProgress';
import { ScanSummaryCard } from '../components/ScanSummaryCard';
import { useAuth } from '../hooks/authContext';
import type { FileUploadResponse, ScanStatus } from '../types/api';

function isTerminal(status?: ScanStatus): boolean {
  return (
    status === 'CLEAN_BY_ENGINE' ||
    status === 'THREAT_DETECTED' ||
    status === 'SCAN_ERROR' ||
    status === 'REJECTED'
  );
}

export function UploadPage() {
  const { user } = useAuth();
  const queryClient = useQueryClient();

  const [uploadingFile, setUploadingFile] = useState<{ name: string; size: number } | null>(null);
  const [progress, setProgress] = useState(0);
  const [uploadError, setUploadError] = useState<string | null>(null);
  const [accepted, setAccepted] = useState<FileUploadResponse | null>(null);

  const maxBytes = user?.maxFileSizeBytes ?? 104_857_600;
  const allowedExtensions = user?.allowedExtensions ?? ['txt', 'pdf', 'png', 'jpg', 'zip'];

  const scanQuery = useQuery({
    queryKey: ['scans', 'detail', accepted?.scanId],
    queryFn: () => api.getScan(accepted!.scanId),
    enabled: !!accepted?.scanId,
    refetchInterval: (query) => {
      const st = query.state.data?.status;
      if (isTerminal(st)) {
        return false;
      }
      return 1000;
    },
  });

  const handleFileSelected = async (file: File) => {
    setUploadError(null);
    setAccepted(null);

    if (file.size === 0) {
      setUploadError('Empty files (0 bytes) cannot be submitted for scanning.');
      return;
    }
    if (file.size > maxBytes) {
      setUploadError(
        `File size not supported: ${formatBytes(file.size)} exceeds the ${formatBytes(maxBytes)} limit.`
      );
      return;
    }

    setUploadingFile({ name: file.name, size: file.size });
    setProgress(0);

    try {
      const response = await api.uploadFileWithProgress(file, setProgress);
      setAccepted(response);
      await queryClient.invalidateQueries({ queryKey: ['scans'] });
    } catch (err) {
      setUploadError(err instanceof ApiClientError ? `${err.code}: ${err.message}` : 'Upload failed');
    } finally {
      setUploadingFile(null);
    }
  };

  const resetForm = () => {
    setAccepted(null);
    setUploadError(null);
    setProgress(0);
  };

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Upload File for Defensive Scan</h1>
        <p className="mt-1 text-sm text-slate-400">
          Uploaded files are validated, fingerprinted with SHA-256, stored in private quarantine, and scanned
          asynchronously by the antivirus engine.
        </p>
      </div>

      {uploadError && (
        <div role="alert" className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-4 text-sm text-rose-200">
          {uploadError}
        </div>
      )}

      {!accepted && !uploadingFile && (
        <FileDropzone
          maxFileSizeBytes={maxBytes}
          allowedExtensions={allowedExtensions}
          onFileSelected={handleFileSelected}
        />
      )}

      {uploadingFile && (
        <UploadProgress fileName={uploadingFile.name} fileSize={uploadingFile.size} percent={progress} />
      )}

      {accepted && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-sky-500/30 bg-sky-500/10 p-4 text-sm">
            <div>
              <p className="font-semibold text-sky-100">
                Submission Accepted — Status: <span className="font-mono">{scanQuery.data?.status ?? accepted.status}</span>
              </p>
              <p className="mt-0.5 font-mono text-xs text-sky-300/90">Scan ID: {accepted.scanId}</p>
            </div>
            <div className="flex items-center gap-2">
              <Link
                to={`/scans/${accepted.scanId}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-400/40 bg-sky-500/20 px-3 py-1.5 text-xs font-medium text-sky-100 hover:bg-sky-500/30"
              >
                Open Full Report
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
              <button
                type="button"
                onClick={resetForm}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700"
              >
                <RotateCcw className="h-3.5 w-3.5" aria-hidden="true" />
                Upload Another
              </button>
            </div>
          </div>

          {scanQuery.data && <ScanSummaryCard scan={scanQuery.data} />}
        </div>
      )}
    </div>
  );
}
