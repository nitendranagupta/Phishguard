"use client";

import { useState, useEffect, useCallback } from "react";
import { scanApi, EmailScanResult, EmailHistoryItem } from "@/services/api";
import { ScanTable } from "@/components/ScanTable";
import { getRiskBgColor, getRiskBadgeColor, formatDate } from "@/utils/helpers";

export default function EmailScannerPage() {
  const [emailContent, setEmailContent] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<EmailScanResult | null>(null);
  const [history, setHistory] = useState<EmailHistoryItem[]>([]);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [classFilter, setClassFilter] = useState("");

  const loadHistory = useCallback(async () => {
    try {
      const res = await scanApi.getEmailHistory(0, 50, search || undefined, classFilter || undefined);
      setHistory(res.data);
    } catch {
      // silently fail
    }
  }, [search, classFilter]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!emailContent.trim()) return;
    setError("");
    setLoading(true);
    setResult(null);
    try {
      const res = await scanApi.scanEmail(emailContent.trim());
      setResult(res.data);
      await loadHistory();
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail || "Scan failed";
      setError(msg);
    }
    setLoading(false);
  };

  const loadSample = (type: string) => {
    const samples: Record<string, string> = {
      phishing: `URGENT: Your account has been suspended!\n\nDear Customer,\n\nWe detected unusual activity on your account. To restore access, please verify your identity immediately by clicking the link below:\n\nhttps://secure-verify-account.xyz/login\n\nFailure to verify within 24 hours will result in permanent account closure.\n\nSecurity Team`,
      suspicious: `Hello,\n\nYour password is about to expire. Please update your account settings by clicking here:\n\nhttps://update-password.example.com\n\nBest regards,\nIT Support`,
      safe: `Hi Team,\n\nJust a reminder that our weekly standup meeting is tomorrow at 10am. Please review the agenda document before the meeting.\n\nSee you all there!\nBest,\nSarah`,
    };
    setEmailContent(samples[type] || "");
  };

  return (
    <div>
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-white">Email Scanner</h1>
        <p className="text-slate-400 mt-1">
          Analyze email content for phishing indicators using AI and rule-based detection
        </p>
      </div>

      <div className="card mb-4">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-medium text-slate-400 uppercase tracking-wider">
            Sample Emails
          </h2>
          <div className="flex gap-2">
            {["phishing", "suspicious", "safe"].map((type) => (
              <button
                key={type}
                onClick={() => loadSample(type)}
                className="px-3 py-1 text-xs rounded-lg border border-slate-600 text-slate-400 hover:text-slate-200 hover:border-slate-500 transition-colors capitalize"
              >
                {type}
              </button>
            ))}
          </div>
        </div>
      </div>

      <div className="card mb-8">
        <form onSubmit={handleScan}>
          <textarea
            value={emailContent}
            onChange={(e) => setEmailContent(e.target.value)}
            className="input-field min-h-[180px] resize-y mb-4"
            placeholder="Paste email content here to analyze for phishing..."
            required
          />
          {error && <p className="mb-3 text-sm text-red-400">{error}</p>}
          <button type="submit" disabled={loading} className="btn-primary">
            {loading ? (
              <span className="flex items-center gap-2">
                <span className="animate-spin rounded-full h-4 w-4 border-t-2 border-b-2 border-white" />
                Analyzing...
              </span>
            ) : (
              "Analyze Email"
            )}
          </button>
        </form>
      </div>

      {result && (
        <div className="mb-8">
          <div className={`rounded-xl border p-6 mb-6 ${getRiskBgColor(result.classification)}`}>
            <div className="flex items-center justify-between mb-4">
              <div>
                <h2 className="text-lg font-semibold text-white">Analysis Result</h2>
              </div>
              <span
                className={`px-4 py-1.5 rounded-full text-sm font-semibold border ${getRiskBadgeColor(
                  result.classification
                )}`}
              >
                {result.classification}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
              <div className="bg-slate-900/50 rounded-lg p-4">
                <p className="text-xs text-slate-500 uppercase mb-1">Risk Score</p>
                <p className="text-3xl font-bold text-white">{result.risk_score}/100</p>
              </div>
              <div className="bg-slate-900/50 rounded-lg p-4">
                <p className="text-xs text-slate-500 uppercase mb-1">Confidence</p>
                <p className="text-lg font-semibold text-white">{result.confidence}</p>
              </div>
              <div className="bg-slate-900/50 rounded-lg p-4">
                <p className="text-xs text-slate-500 uppercase mb-1">Scan Date</p>
                <p className="text-lg font-semibold text-white">
                  {formatDate(result.created_at)}
                </p>
              </div>
            </div>

            {result.keywords_found && result.keywords_found.length > 0 && (
              <div className="mb-3">
                <h3 className="text-xs text-slate-500 uppercase mb-2">Keywords Detected</h3>
                <div className="flex flex-wrap gap-2">
                  {result.keywords_found.map((kw, i) => (
                    <span
                      key={i}
                      className="px-2.5 py-1 bg-slate-900/50 border border-slate-600 rounded-lg text-xs text-slate-300"
                    >
                      {kw}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {result.pattern_matches && result.pattern_matches.length > 0 && (
              <div className="mb-3">
                <h3 className="text-xs text-slate-500 uppercase mb-2">Threat Patterns</h3>
                <div className="flex flex-wrap gap-2">
                  {result.pattern_matches.map((p, i) => (
                    <span
                      key={i}
                      className="px-2.5 py-1 bg-red-500/10 border border-red-500/20 rounded-lg text-xs text-red-400 capitalize"
                    >
                      {p.replace(/_/g, " ")}
                    </span>
                  ))}
                </div>
              </div>
            )}

            {result.urls_found && result.urls_found.length > 0 && (
              <div className="mb-3">
                <h3 className="text-xs text-slate-500 uppercase mb-2">URLs Found</h3>
                <div className="space-y-1">
                  {result.urls_found.map((u, i) => (
                    <p key={i} className="text-sm text-primary-400 break-all">
                      {u}
                    </p>
                  ))}
                </div>
              </div>
            )}

            {result.ai_explanation && (
              <div className="p-4 bg-slate-900/50 rounded-lg mt-4">
                <h3 className="text-xs text-slate-500 uppercase mb-2">AI Analysis</h3>
                <p className="text-sm text-slate-300">{result.ai_explanation}</p>
              </div>
            )}
          </div>
        </div>
      )}

      <div className="card">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 mb-4">
          <h2 className="text-lg font-semibold text-white">Analysis History</h2>
          <div className="flex gap-2 w-full sm:w-auto">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="input-field flex-1 sm:w-48"
              placeholder="Search content..."
            />
            <select
              value={classFilter}
              onChange={(e) => setClassFilter(e.target.value)}
              className="input-field w-auto"
            >
              <option value="">All</option>
              <option value="SAFE">Safe</option>
              <option value="SUSPICIOUS">Suspicious</option>
              <option value="PHISHING">Phishing</option>
            </select>
          </div>
        </div>
        <ScanTable scans={history} type="email" />
      </div>
    </div>
  );
}
