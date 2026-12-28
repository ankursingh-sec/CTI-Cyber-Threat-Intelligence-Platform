export type IOCType =
  | 'IPv4'
  | 'IPv6'
  | 'DOMAIN'
  | 'URL'
  | 'MD5'
  | 'SHA1'
  | 'SHA256'
  | 'CVE';

export type RiskLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export type UserRole = 'ADMIN' | 'ANALYST' | 'VIEWER';

export interface IIOCDetectionResult {
  value: string;
  type: IOCType;
  normalizedValue: string;
}

export interface IApiResponse<T = any> {
  success: boolean;
  data?: T;
  message?: string;
  error?: {
    code: string;
    message: string;
    details?: any;
  };
}

export interface IAuthTokenPayload {
  userId: string;
  email: string;
  role: UserRole;
}
