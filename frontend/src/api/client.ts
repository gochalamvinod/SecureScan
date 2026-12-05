import type {
  AdminHealth,
  AdminSettings,
  ApiErrorPayload,
  AuditEventItem,
  AuthResponse,
  CurrentUser,
  FileUploadResponse,
  PagedResponse,
  ScanDetail,
  ScanStatus,
  ScanSummary,
} from '../types/api';

const API_BASE = '/api/v1';

export class ApiClientError extends Error {
  status: number;
  code: string;
  details?: { field: string; message: string }[];

  constructor(status: number, code: string, message: string, details?: { field: string; message: string }[]) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function getCookieValue(name: string): string | null {
  if (typeof document === 'undefined') {
    return null;
  }
  const cookies = document.cookie ? document.cookie.split('; ') : [];
  for (const entry of cookies) {
    const idx = entry.indexOf('=');
    if (idx > 0 && entry.slice(0, idx) === name) {
      return decodeURIComponent(entry.slice(idx + 1));
    }
  }
  return null;
}

async function ensureCsrfToken(): Promise<string | null> {
  const existing = getCookieValue('XSRF-TOKEN');
  if (existing) {
    return existing;
  }
  const resp = await fetch(`${API_BASE}/auth/csrf`, { credentials: 'include' });
  if (resp.ok) {
    const data = (await resp.json()) as { token?: string };
    return getCookieValue('XSRF-TOKEN') ?? data.token ?? null;
  }
  return null;
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const method = (init.method ?? 'GET').toUpperCase();
  const headers = new Headers(init.headers ?? {});

  if (method !== 'GET' && method !== 'HEAD' && method !== 'OPTIONS') {
    const xsrf = await ensureCsrfToken();
    if (xsrf && !headers.has('X-XSRF-TOKEN')) {
      headers.set('X-XSRF-TOKEN', xsrf);
    }
  }

  if (init.body && typeof init.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: 'include',
  });

  if (response.status === 204) {
    return undefined as T;
  }

  const contentType = response.headers.get('content-type') ?? '';
  const isJson = contentType.includes('application/json');

  if (!response.ok) {
    if (isJson) {
      const err = (await response.json()) as ApiErrorPayload;
      throw new ApiClientError(response.status, err.code, err.message, err.details);
    }
    throw new ApiClientError(response.status, 'HTTP_ERROR', `Request failed with status ${response.status}`);
  }

  return (await response.json()) as T;
}

export const api = {
  async register(email: string, password: string): Promise<AuthResponse> {
    return request<AuthResponse>('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
  },

  async login(email: string, password: string): Promise<AuthResponse> {
    return request<AuthResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    });
  },

  async logout(): Promise<void> {
    return request<void>('/auth/logout', { method: 'POST' });
  },

  async me(): Promise<CurrentUser> {
    return request<CurrentUser>('/auth/me');
  },

  async uploadFileWithProgress(
    file: File,
    onProgress: (percent: number) => void
  ): Promise<FileUploadResponse> {
    const xsrf = await ensureCsrfToken();
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${API_BASE}/files`, true);
      xhr.withCredentials = true;
      if (xsrf) {
        xhr.setRequestHeader('X-XSRF-TOKEN', xsrf);
      }

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable && event.total > 0) {
          onProgress(Math.round((event.loaded / event.total) * 100));
        }
      };

      xhr.onload = () => {
        try {
          const parsed = JSON.parse(xhr.responseText || '{}');
          if (xhr.status >= 200 && xhr.status < 300) {
            resolve(parsed as FileUploadResponse);
          } else {
            const err = parsed as ApiErrorPayload;
            reject(new ApiClientError(xhr.status, err.code ?? 'UPLOAD_FAILED', err.message ?? 'Upload failed'));
          }
        } catch {
          reject(new ApiClientError(xhr.status, 'UPLOAD_FAILED', `Upload failed with status ${xhr.status}`));
        }
      };

      xhr.onerror = () => {
        reject(new ApiClientError(0, 'NETWORK_ERROR', 'Network error while uploading file'));
      };

      const formData = new FormData();
      formData.append('file', file);
      xhr.send(formData);
    });
  },

  async getScan(scanId: string): Promise<ScanDetail> {
    return request<ScanDetail>(`/scans/${encodeURIComponent(scanId)}`);
  },

  async listScans(params: {
    page?: number;
    size?: number;
    status?: ScanStatus | '';
    search?: string;
  }): Promise<PagedResponse<ScanDetail>> {
    const sp = new URLSearchParams();
    sp.set('page', String(params.page ?? 0));
    sp.set('size', String(params.size ?? 20));
    if (params.status) {
      sp.set('status', params.status);
    }
    if (params.search && params.search.trim()) {
      sp.set('search', params.search.trim());
    }
    return request<PagedResponse<ScanDetail>>(`/scans?${sp.toString()}`);
  },

  async getScanSummary(): Promise<ScanSummary> {
    return request<ScanSummary>('/scans/summary');
  },

  async downloadScanReport(scanId: string): Promise<ScanDetail> {
    return request<ScanDetail>(`/scans/${encodeURIComponent(scanId)}/report`);
  },

  async deleteFile(fileId: string): Promise<void> {
    return request<void>(`/files/${encodeURIComponent(fileId)}`, { method: 'DELETE' });
  },

  async getAdminHealth(): Promise<AdminHealth> {
    return request<AdminHealth>('/admin/health');
  },

  async listFailedScans(page = 0, size = 20): Promise<PagedResponse<ScanDetail>> {
    return request<PagedResponse<ScanDetail>>(`/admin/scans/failed?page=${page}&size=${size}`);
  },

  async retryScan(scanId: string): Promise<FileUploadResponse> {
    return request<FileUploadResponse>(`/admin/scans/${encodeURIComponent(scanId)}/retry`, {
      method: 'POST',
    });
  },

  async getAdminSettings(): Promise<AdminSettings> {
    return request<AdminSettings>('/admin/settings');
  },

  async updateAdminSettings(maxFileSizeBytes: number, retentionDays: number): Promise<AdminSettings> {
    return request<AdminSettings>('/admin/settings', {
      method: 'PUT',
      body: JSON.stringify({ maxFileSizeBytes, retentionDays }),
    });
  },

  async runRetentionCleanup(): Promise<{ deletedFiles: number }> {
    return request<{ deletedFiles: number }>('/admin/retention/run', { method: 'POST' });
  },

  async listAuditEvents(page = 0, size = 25): Promise<PagedResponse<AuditEventItem>> {
    return request<PagedResponse<AuditEventItem>>(`/admin/audit-events?page=${page}&size=${size}`);
  },
};
