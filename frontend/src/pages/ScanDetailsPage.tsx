import { Link, useNavigate, useParams } from 'react-router-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft } from 'lucide-react';
import { api, ApiClientError } from '../api/client';
import { ScanSummaryCard } from '../components/ScanSummaryCard';

export function ScanDetailsPage() {
  const { scanId } = useParams<{ scanId: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  const scanQuery = useQuery({
    queryKey: ['scans', 'detail', scanId],
    queryFn: () => api.getScan(scanId!),
    enabled: !!scanId,
    refetchInterval: (query) => {
      const st = query.state.data?.status;
      if (st === 'QUEUED' || st === 'SCANNING') {
        return 1000;
      }
      return false;
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (fileId: string) => api.deleteFile(fileId),
    onSuccess: async () => {
      await queryClient.invalidateQueries({ queryKey: ['scans'] });
      navigate('/scans', { replace: true });
    },
  });

  const handleDownloadReport = async () => {
    if (!scanId) return;
    const report = await api.downloadScanReport(scanId);
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `securescan-report-${scanId}.json`;
    anchor.click();
    URL.revokeObjectURL(url);
  };

  if (scanQuery.isLoading) {
    return <div className="py-12 text-center text-sm text-slate-400">Loading scan details...</div>;
  }

  if (scanQuery.isError || !scanQuery.data) {
    const msg =
      scanQuery.error instanceof ApiClientError ? scanQuery.error.message : 'Unable to load scan details';
    return (
      <div className="space-y-4">
        <Link to="/scans" className="inline-flex items-center gap-1.5 text-sm text-sky-400 hover:underline">
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          Back to Scan History
        </Link>
        <div role="alert" className="rounded-xl border border-rose-500/40 bg-rose-950/30 p-5 text-sm text-rose-200">
          {msg}
        </div>
      </div>
    );
  }

  const scan = scanQuery.data;

  return (
    <div className="space-y-5">
      <Link to="/scans" className="inline-flex items-center gap-1.5 text-sm text-sky-400 hover:underline">
        <ArrowLeft className="h-4 w-4" aria-hidden="true" />
        Back to Scan History
      </Link>

      <ScanSummaryCard
        scan={scan}
        onDownloadReport={handleDownloadReport}
        onDeleteFile={() => deleteMutation.mutate(scan.fileId)}
        isDeleting={deleteMutation.isPending}
      />
    </div>
  );
}
