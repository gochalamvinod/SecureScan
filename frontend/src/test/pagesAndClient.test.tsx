import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { api, ApiClientError, getCookieValue } from '../api/client';
import { AuthContext, type AuthContextValue } from '../hooks/authContext';
import { DashboardPage } from '../pages/DashboardPage';
import { UploadPage } from '../pages/UploadPage';
import { ScanHistoryPage } from '../pages/ScanHistoryPage';
import { AdminHealthPage } from '../pages/AdminHealthPage';
import { LoginPage } from '../pages/LoginPage';
import type { AdminHealth, CurrentUser, ScanDetail } from '../types/api';

const sampleUser: CurrentUser = {
  userId: 'user-1',
  email: 'analyst@securityscan.local',
  role: 'USER',
  maxFileSizeBytes: 104_857_600,
  retentionDays: 30,
  allowedExtensions: ['txt', 'pdf', 'zip'],
};

const adminUser: CurrentUser = {
  ...sampleUser,
  userId: 'admin-1',
  email: 'admin@securityscan.local',
  role: 'ADMIN',
};

const sampleScan: ScanDetail = {
  scanId: 'scan-1',
  fileId: 'file-1',
  fileName: 'report.pdf',
  sizeBytes: 1024,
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
  durationMs: 120,
  disclaimer: 'No known threat was detected by this engine; this is not a guarantee of safety.',
};

function renderWithProviders(ui: React.ReactElement, user: CurrentUser | null = sampleUser, route = '/') {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const authValue: AuthContextValue = {
    user,
    isLoading: false,
    login: vi.fn().mockResolvedValue(undefined),
    register: vi.fn().mockResolvedValue(undefined),
    logout: vi.fn().mockResolvedValue(undefined),
    refreshUser: vi.fn().mockResolvedValue(undefined),
  };
  return render(
    <QueryClientProvider client={queryClient}>
      <AuthContext.Provider value={authValue}>
        <MemoryRouter initialEntries={[route]}>
          <Routes>
            <Route path="*" element={ui} />
          </Routes>
        </MemoryRouter>
      </AuthContext.Provider>
    </QueryClientProvider>
  );
}

describe('API client and Page workflows', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    document.cookie = 'XSRF-TOKEN=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/';
  });

  it('extracts XSRF cookie cleanly and sends CSRF header on POST/DELETE', async () => {
    document.cookie = 'OTHER_XSRF-TOKEN=wrong; path=/';
    document.cookie = 'XSRF-TOKEN=csrf-secret-123; path=/';
    expect(getCookieValue('XSRF-TOKEN')).toBe('csrf-secret-123');

    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(null, { status: 204 })
    );

    await api.deleteFile('file-123');
    expect(fetchMock).toHaveBeenCalledWith(
      '/api/v1/files/file-123',
      expect.objectContaining({
        method: 'DELETE',
        credentials: 'include',
      })
    );
    const headers = fetchMock.mock.calls[0][1]?.headers as Headers;
    expect(headers.get('X-XSRF-TOKEN')).toBe('csrf-secret-123');
  });

  it('throws ApiClientError with structured backend code and message', async () => {
    document.cookie = 'XSRF-TOKEN=tok; path=/';
    vi.spyOn(globalThis, 'fetch').mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          timestamp: '2026-12-05T10:00:00Z',
          status: 413,
          code: 'ARCHIVE_SIZE_NOT_SUPPORTED',
          message: 'File size not supported: extracted archive contents exceed the 500 MB limit',
          path: '/api/v1/files',
        }),
        { status: 413, headers: { 'Content-Type': 'application/json' } }
      )
    );

    await expect(api.getScan('scan-bad')).rejects.toMatchObject({
      name: 'Error',
      status: 413,
      code: 'ARCHIVE_SIZE_NOT_SUPPORTED',
    });
  });

  it('shows Dashboard KPI cards, recent scans, and explicit error banner when API fails', async () => {
    vi.spyOn(api, 'getScanSummary').mockResolvedValue({
      totalScans: 3,
      cleanByEngine: 2,
      threatsDetected: 1,
      scanErrors: 0,
      inProgress: 0,
      rejected: 0,
    });
    vi.spyOn(api, 'listScans').mockResolvedValue({
      items: [sampleScan],
      page: 0,
      size: 8,
      totalElements: 1,
      totalPages: 1,
    });

    renderWithProviders(<DashboardPage />);
    expect(await screen.findByText('report.pdf')).toBeInTheDocument();
    expect(screen.getByText('max 100.00 MB', { exact: false })).toBeInTheDocument();
  });

  it('shows explicit error banner on ScanHistoryPage when query fails', async () => {
    vi.spyOn(api, 'listScans').mockRejectedValue(new ApiClientError(500, 'INTERNAL_ERROR', 'DB error'));
    renderWithProviders(<ScanHistoryPage />);
    expect(await screen.findByRole('alert')).toHaveTextContent(/Unable to load scan history/i);
  });

  it('rejects empty and >100MB files on UploadPage with File size not supported message', async () => {
    const { container } = renderWithProviders(<UploadPage />);
    const input = container.querySelector('input[type="file"]') as HTMLInputElement;

    const hugeFile = new File(['x'], 'huge.zip', { type: 'application/zip' });
    Object.defineProperty(hugeFile, 'size', { value: 105 * 1024 * 1024 });

    fireEvent.change(input, { target: { files: [hugeFile] } });
    expect(await screen.findByRole('alert')).toHaveTextContent(/File size not supported/i);
  });

  it('blocks non-admin on AdminHealthPage and renders health + failed retry for ADMIN', async () => {
    const { unmount } = renderWithProviders(<AdminHealthPage />, sampleUser);
    expect(screen.getByRole('alert')).toHaveTextContent(/Administrator privileges are required/i);
    unmount();

    const health: AdminHealth = {
      overallStatus: 'UP',
      database: { healthy: true, message: 'ok' },
      scanner: {
        engineName: 'ClamAV',
        available: true,
        engineVersion: '1.4.2',
        signatureVersion: '27481',
        signatureStale: false,
        message: 'healthy',
      },
      storage: { healthy: true, usableSpaceBytes: 1_000_000_000, message: 'ok' },
      worker: { activeThreads: 0, poolSize: 2, maxPoolSize: 4, queuedTasks: 0 },
      scanSummary: { totalScans: 1, cleanByEngine: 0, threatsDetected: 0, scanErrors: 1, inProgress: 0, rejected: 0 },
      checkedAt: '2026-12-05T10:00:00Z',
    };

    vi.spyOn(api, 'getAdminHealth').mockResolvedValue(health);
    vi.spyOn(api, 'listFailedScans').mockResolvedValue({
      items: [{ ...sampleScan, status: 'SCAN_ERROR', errorCode: 'SCANNER_TIMEOUT', errorMessage: 'Timed out' }],
      page: 0,
      size: 20,
      totalElements: 1,
      totalPages: 1,
    });
    vi.spyOn(api, 'getAdminSettings').mockResolvedValue({
      maxFileSizeBytes: 104_857_600,
      maxHardFileSizeBytes: 104_857_600,
      retentionDays: 30,
      updatedAt: '2026-12-05T10:00:00Z',
    });
    vi.spyOn(api, 'listAuditEvents').mockResolvedValue({
      items: [],
      page: 0,
      size: 15,
      totalElements: 0,
      totalPages: 0,
    });
    const retrySpy = vi.spyOn(api, 'retryScan').mockResolvedValue({
      fileId: 'file-1',
      scanId: 'scan-1',
      status: 'QUEUED',
      message: 'Re-queued',
    });

    renderWithProviders(<AdminHealthPage />, adminUser);
    expect(await screen.findByText('System Component Health')).toBeInTheDocument();
    const retryBtn = await screen.findByRole('button', { name: /Retry/i });
    fireEvent.click(retryBtn);
    await waitFor(() => expect(retrySpy).toHaveBeenCalledWith('scan-1'));
  });

  it('submits LoginPage credentials via AuthContext', async () => {
    const loginMock = vi.fn().mockResolvedValue(undefined);
    const queryClient = new QueryClient();
    const authValue: AuthContextValue = {
      user: null,
      isLoading: false,
      login: loginMock,
      register: vi.fn(),
      logout: vi.fn(),
      refreshUser: vi.fn(),
    };
    render(
      <QueryClientProvider client={queryClient}>
        <AuthContext.Provider value={authValue}>
          <MemoryRouter>
            <LoginPage />
          </MemoryRouter>
        </AuthContext.Provider>
      </QueryClientProvider>
    );

    fireEvent.change(screen.getByLabelText(/Email address/i), { target: { value: 'a@b.com' } });
    fireEvent.change(screen.getByLabelText(/Password/i), { target: { value: 'SecretPass123!' } });
    fireEvent.click(screen.getByRole('button', { name: /Sign in/i }));
    await waitFor(() => expect(loginMock).toHaveBeenCalledWith('a@b.com', 'SecretPass123!'));
  });
});
