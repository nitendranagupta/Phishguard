import axios from "axios";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

const api = axios.create({
  baseURL: API_BASE,
  headers: { "Content-Type": "application/json" },
});

api.interceptors.request.use((config) => {
  if (typeof window !== "undefined") {
    const token = localStorage.getItem("token");
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response?.status === 401 && typeof window !== "undefined") {
      localStorage.removeItem("token");
      localStorage.removeItem("user");
      window.location.href = "/login";
    }
    return Promise.reject(error);
  }
);

export interface AuthResponse {
  access_token: string;
  token_type: string;
}

export interface UserProfile {
  id: string;
  name: string;
  email: string;
  role: string;
  created_at: string;
  total_scans: number;
}

export interface URLScanResult {
  id: string;
  url: string;
  risk_score: number;
  risk_level: string;
  status: string;
  reasons: string[];
  features?: Record<string, unknown>;
  virustotal?: Record<string, unknown>;
  safe_browsing?: Record<string, unknown>;
  whois?: Record<string, unknown>;
  ai_analysis?: {
    classification: string;
    confidence: string;
    explanation: string;
    techniques: string[];
  } | null;
  shortener_info?: {
    is_shortener: boolean;
    original_url: string;
    resolved_url: string;
    redirect_count?: number;
    domain_changes?: boolean;
  } | null;
  created_at: string;
}

export interface EmailScanResult {
  id: string;
  email_content: string;
  classification: string;
  risk_score: number;
  confidence: string;
  keywords_found: string[];
  urls_found: string[];
  pattern_matches: string[];
  ai_explanation?: string;
  created_at: string;
}

export interface DashboardStats {
  total_scans: number;
  url_stats: {
    total: number;
    safe: number;
    suspicious: number;
    phishing: number;
  };
  email_stats: {
    total: number;
    safe: number;
    suspicious: number;
    phishing: number;
  };
  daily_scans: Array<{
    date: string;
    url_scans: number;
    email_scans: number;
    total: number;
  }>;
  threat_distribution: {
    safe: number;
    suspicious: number;
    phishing: number;
  };
}

export interface ScanHistoryItem {
  id: string;
  url: string;
  risk_score: number;
  risk_level: string;
  result?: Record<string, unknown>;
  created_at: string;
}

export interface EmailHistoryItem {
  id: string;
  email_content: string;
  classification: string;
  risk_score: number;
  result?: Record<string, unknown>;
  created_at: string;
}

export interface ReportItem {
  id: string;
  report_type: string;
  report_data: Record<string, unknown>;
  created_at: string;
}

export const authApi = {
  register: (name: string, email: string, password: string) =>
    api.post<AuthResponse>("/api/auth/register", { name, email, password }),

  login: (email: string, password: string) =>
    api.post<AuthResponse>("/api/auth/login", { email, password }),

  getProfile: () => api.get<UserProfile>("/api/auth/profile"),
};

export const scanApi = {
  scanUrl: (url: string) =>
    api.post<URLScanResult>("/api/scan/url", { url }),

  getUrlHistory: (skip = 0, limit = 50, search?: string, riskLevel?: string) =>
    api.get<ScanHistoryItem[]>("/api/scan/url/history", {
      params: { skip, limit, search, risk_level: riskLevel },
    }),

  getUrlScan: (id: string) =>
    api.get<URLScanResult>(`/api/scan/url/${id}`),

  scanEmail: (email_content: string) =>
    api.post<EmailScanResult>("/api/scan/email", { email_content }),

  getEmailHistory: (skip = 0, limit = 50, search?: string, classification?: string) =>
    api.get<EmailHistoryItem[]>("/api/scan/email/history", {
      params: { skip, limit, search, classification },
    }),
};

export const dashboardApi = {
  getStats: () => api.get<DashboardStats>("/api/dashboard/stats"),
};

export const reportsApi = {
  generate: () => api.post("/api/reports/generate"),
  getAll: (skip = 0, limit = 20) =>
    api.get<ReportItem[]>("/api/reports", { params: { skip, limit } }),
  downloadPdf: (id: string) =>
    api.get(`/api/reports/${id}/pdf`, { responseType: "blob" }),
};

export default api;
