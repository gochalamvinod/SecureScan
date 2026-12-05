import { render, screen, fireEvent } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { ScanStatusBadge } from '../components/ScanStatusBadge';
import { ThreatDetails } from '../components/ThreatDetails';
import { ScanSummaryCard } from '../components/ScanSummaryCard';
import { FileDropzone } from '../components/FileDropzone';
import type { ScanDetail } from '../types/api';

const baseScan: ScanDetail = {
  scanId: '9b70d1f3-4c5c-4bd1-81d4-1fbfbe3e71e0',
  fileId: 'b2c8c2b7-0b3c-4d64-a0aa-08b40a7f91a1',
  fileName: 'invoice.pdf',
  sizeBytes: 48210,
  sha256: 'a'.repeat(64),
  detectedContentType: 'application/pdf',
  status: 'CLEAN_BY_ENGINE',
  verdict: 'NO_KNOWN_THREAT_DETECTED',
  engine: 'ClamAV',
  engineVersion: '1.4.2',
  signatureVersion: '27481',
  attemptCount: 1,
  createdAt: '2026-12-05T10:00:00Z',
  scannedAt: '2026-12-05T10:00:01Z',
  durationMs: 430,
  disclaimer: 'No known threat was detected by this engine; this is not a guarantee of safety.',
};

describe('SecureScan UI Components', () => {
  it('renders accurate labels for every scan status', () => {
    const { rerender } = render(<ScanStatusBadge status="QUEUED" />);
    expect(screen.getByText('Queued')).toBeInTheDocument();

    rerender(<ScanStatusBadge status="SCANNING" />);
    expect(screen.getByText('Scanning')).toBeInTheDocument();

    rerender(<ScanStatusBadge status="CLEAN_BY_ENGINE" />);
    expect(screen.getByText('Clean by Engine')).toBeInTheDocument();

    rerender(<ScanStatusBadge status="THREAT_DETECTED" />);
    expect(screen.getByText('Threat Detected')).toBeInTheDocument();

    rerender(<ScanStatusBadge status="SCAN_ERROR" />);
    expect(screen.getByText('Scan Error')).toBeInTheDocument();
  });

  it('clearly distinguishes SCAN_ERROR from CLEAN_BY_ENGINE and displays threat details', () => {
    const { rerender } = render(
      <ThreatDetails
        scan={{
          ...baseScan,
          status: 'SCAN_ERROR',
          verdict: 'SCAN_ERROR',
          errorCode: 'SCANNER_TIMEOUT',
          errorMessage: 'ClamAV daemon timed out',
          disclaimer: 'The antivirus engine could not complete this scan. Do not treat this file as clean.',
        }}
      />
    );
    expect(screen.getByRole('alert')).toHaveTextContent('Scan Did Not Complete (SCANNER_TIMEOUT)');
    expect(screen.getByRole('alert')).toHaveTextContent('Do not treat this file as clean');

    rerender(
      <ThreatDetails
        scan={{
          ...baseScan,
          status: 'THREAT_DETECTED',
          verdict: 'THREAT_DETECTED',
          threatName: 'Win.Test.EICAR_HDB-1',
          disclaimer: 'Known malware signature detected by this engine.',
        }}
      />
    );
    expect(screen.getByRole('alert')).toHaveTextContent('Win.Test.EICAR_HDB-1');
  });

  it('escapes untrusted filename text safely and fires report/delete callbacks', () => {
    const onDownload = vi.fn();
    const onDelete = vi.fn();
    const { container } = render(
      <ScanSummaryCard
        scan={{
          ...baseScan,
          fileName: '<img src=x onerror=alert(1)>.txt',
        }}
        onDownloadReport={onDownload}
        onDeleteFile={onDelete}
      />
    );

    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByText('<img src=x onerror=alert(1)>.txt')).toBeInTheDocument();
    expect(screen.getByText(baseScan.disclaimer)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /JSON Report/i }));
    expect(onDownload).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: /Delete File/i }));
    expect(onDelete).toHaveBeenCalledTimes(1);
  });

  it('displays upload constraints and selects files in FileDropzone', () => {
    const onSelect = vi.fn();
    const { container } = render(
      <FileDropzone
        maxFileSizeBytes={10_485_760}
        allowedExtensions={['txt', 'pdf']}
        onFileSelected={onSelect}
      />
    );

    expect(screen.getByText('10.00 MB')).toBeInTheDocument();
    expect(screen.getByText('.txt')).toBeInTheDocument();
    expect(screen.getByText('.pdf')).toBeInTheDocument();

    const input = container.querySelector('input[type="file"]') as HTMLInputElement;
    const sample = new File(['hello'], 'hello.txt', { type: 'text/plain' });
    fireEvent.change(input, { target: { files: [sample] } });
    expect(onSelect).toHaveBeenCalledWith(sample);
  });
});
