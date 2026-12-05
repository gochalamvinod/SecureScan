export type Role = 'USER' | 'ADMIN';

export type ScanStatus =
  | 'QUEUED'
  | 'SCANNING'
  | 'CLEAN_BY_ENGINE'
  | 'THREAT_DETECTED'
  | 'SCAN_ERROR'
  | 'REJECTED';

export type ScanVerdict =
  | 'NO_KNOWN_THREAT_DETECTED'
  | 'THREAT_DETECTED'
  | 'SCAN_ERROR'
  | 'REJECTED';

export interface AuthResponse {
  userId: string;
  email: string;
  role: Role;
  accessToken: string;
  tokenType: string;
  expiresInSeconds: number;
}

export interface CurrentUser {
  userId: string;
  email: string;
  role: Role;
  maxFileSizeBytes: number;
  retentionDays: number;
  allowedExtensions: string[];
}

export interface FileUploadResponse {
  fileId: string;
  scanId: string;
  status: ScanStatus;
  message: string;
}

export interface ScanDetail {
  scanId: string;
  fileId: string;
  fileName: string;
  sizeBytes: number;
  sha256: string;
  detectedContentType?: string;
  status: ScanStatus;
  verdict?: ScanVerdict;
  threatName?: string;
  engine?: string;
  engineVersion?: string;
  signatureVersion?: string;
  errorCode?: string;
  errorMessage?: string;
  attemptCount: number;
  createdAt: string;
  startedAt?: string;
  scannedAt?: string;
  expiresAt?: string;
  durationMs?: number;
  disclaimer: string;
}

export interface ScanSummary {
  totalScans: number;
  cleanByEngine: number;
  threatsDetected: number;
  scanErrors: number;
  inProgress: number;
  rejected: number;
}

export interface PagedResponse<T> {
  items: T[];
  page: number;
  size: number;
  totalElements: number;
  totalPages: number;
}

export interface AdminHealth {
  overallStatus: 'UP' | 'DEGRADED' | 'DOWN';
  database: {
    healthy: boolean;
    message: string;
  };
  scanner: {
    engineName: string;
    available: boolean;
    engineVersion?: string;
    signatureVersion?: string;
    signatureUpdatedAt?: string;
    signatureStale: boolean;
    message: string;
  };
  storage: {
    healthy: boolean;
    usableSpaceBytes: number;
    message: string;
  };
  worker: {
    activeThreads: number;
    poolSize: number;
    maxPoolSize: number;
    queuedTasks: number;
  };
  scanSummary: ScanSummary;
  checkedAt: string;
}

export interface AdminSettings {
  maxFileSizeBytes: number;
  maxHardFileSizeBytes: number;
  retentionDays: number;
  updatedAt: string;
  updatedBy?: string;
}

export interface AuditEventItem {
  id: string;
  actorId?: string;
  eventType: string;
  resourceId?: string;
  createdAt: string;
  details: string;
}

export interface ApiErrorPayload {
  timestamp: string;
  status: number;
  code: string;
  message: string;
  path: string;
  correlationId?: string;
  details?: { field: string; message: string }[];
}
