"use client";

import { useState, useEffect, useCallback } from "react";
import { scanApi, URLScanResult, ScanHistoryItem } from "@/services/api";
import { ScanTable } from "@/components/ScanTable";
import { getRiskBgColor, getRiskBadgeColor, formatDate } from "@/utils/helpers";

export default function URLScannerPage() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<URLScanResult | null>(null);
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [riskFilter, setRiskFilter] = useState("");

  const loadHistory = useCallback(async () => {
    try {
      const res = await scanApi.getUrlHistory(0, 50, search || undefined, riskFilter || undefined);
      setHistory(res.data);
    } catch {
      // silently fail
    }
  }, [search, riskFilter]);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!url.trim()) return;
    setError("");
    setLoading(true);
    setResult(null);
    try {
      const res = await scanApi.scanUrl(url.trim());
      setResult(res.data);
      await loadHistory();
    } catch (err: unknown) {
      const msg = (err as { response?: { data?: { detail?: string } } })?.response?.data?.detail || "Scan failed";
      setError(msg);
    }
    setLoading(false);
  };

  return (
    <div>
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-white">URL Scanner</h1>
        <p className="text-slate-400 mt-1">
          Analyze URLs for phishing and malicious indicators
        </p>
      </div>

      <div className="card mb-8">
        <form onSubmit={handleScan} className="flex gap-3">
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            className="input-field flex-1"
            placeholder="Enter URL to scan (e.g., https://example.com)"
            required
          />
          <button type="submit" disabled={loading} className="btn-primary whitespace-nowrap">
            {loading ? (
              <span className="flex items-center gap-2">
                <span className="animate-spin rounded-full h-4 w-4 border-t-2 border-b-2 border-white" />
                Scanning...
              </span>
            ) : (
              "Scan URL"
            )}
          </button>
        </form>
        {error && (
          <p className="mt-3 text-sm text-red-400">{error}</p>
        )}
      </div>

      {result && (
        <div className="mb-8">
          <div className={`rounded-xl border p-6 mb-6 ${getRiskBgColor(result.risk_level)}`}>
            <div className="flex items-center justify-between mb-4">
              <div>
                <h2 className="text-lg font-semibold text-white">Scan Result</h2>
                <p className="text-sm text-slate-400 break-all">{result.url}</p>
              </div>
              <span
                className={`px-4 py-1.5 rounded-full text-sm font-semibold border ${getRiskBadgeColor(
                  result.risk_level
                )}`}
              >
                {result.risk_level}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 mb-4">
              <div className="bg-slate-900/50 rounded-lg p-4">
                <p className="text-xs text-slate-500 uppercase mb-1">Risk Score</p>
                <p className="text-3xl font-bold text-white">{result.risk_score}/100</p>
              </div>
              <div className="bg-slate-900/50 rounded-lg p-4">
                <p className="text-xs text-slate-500 uppercase mb-1">Status</p>
                <p className="text-lg font-semibold text-white">{result.status}</p>
              </div>
              <div className="bg-slate-900/50 rounded-lg p-4">
                <p className="text-xs text-slate-500 uppercase mb-1">Scan Date</p>
                <p className="text-lg font-semibold text-white">
                  {formatDate(result.created_at)}
                </p>
              </div>
            </div>

            {result.reasons && result.reasons.length > 0 && (
              <div>
                <h3 className="text-sm font-medium text-slate-400 mb-2">Reasons</h3>
                <div className="space-y-1">
                  {result.reasons.map((reason, i) => (
                    <div key={i} className="flex items-center gap-2 text-sm text-slate-300">
                      <span className="text-red-400">&#x2022;</span>
                      {reason}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {result.virustotal?.available && (
              <div className="mt-4 p-3 bg-slate-900/50 rounded-lg">
                <h3 className="text-xs text-slate-500 uppercase mb-1">VirusTotal</h3>
                <p className="text-sm text-slate-300">
                  {result.virustotal.flagged
                    ? `Detected by ${result.virustotal.malicious} out of ${result.virustotal.total} vendors`
                    : "No detections"}
                </p>
              </div>
            )}

            {result.safe_browsing?.available && (
              <div className="mt-2 p-3 bg-slate-900/50 rounded-lg">
                <h3 className="text-xs text-slate-500 uppercase mb-1">Google Safe Browsing</h3>
                <p className="text-sm text-slate-300">
                  {result.safe_browsing.threats_found
                    ? `Threats found: ${result.safe_browsing.threat_names?.join(", ")}`
                    : "No threats detected"}
                </p>
              </div>
            )}

            {result.shortener_info?.is_shortener && (
              <div className="mt-2 p-3 bg-yellow-500/10 border border-yellow-500/20 rounded-lg">
                <h3 className="text-xs text-yellow-400 uppercase mb-1">URL Shortener Detected</h3>
                <p className="text-sm text-slate-300">
                  Original: {result.shortener_info.original_url}
                </p>
                <p className="text-sm text-yellow-300 mt-1">
                  Resolved: {result.shortener_info.resolved_url}
                </p>
              </div>
            )}

            {result.ai_analysis && (
              <div className="mt-2 p-3 bg-primary-500/10 border border-primary-500/20 rounded-lg">
                <h3 className="text-xs text-primary-400 uppercase mb-1">AI Analysis</h3>
                <p className="text-sm text-slate-300">
                  {result.ai_analysis.classification} ({result.ai_analysis.confidence} confidence)
                </p>
                <p className="text-sm text-slate-400 mt-1">{result.ai_analysis.explanation}</p>
                {result.ai_analysis.techniques?.length > 0 && (
                  <div className="flex flex-wrap gap-1 mt-2">
                    {result.ai_analysis.techniques.map((t: string, i: number) => (
                      <span key={i} className="px-2 py-0.5 bg-slate-900/50 border border-slate-600 rounded text-xs text-slate-400">
                        {t}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      <div className="card">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 mb-4">
          <h2 className="text-lg font-semibold text-white">Scan History</h2>
          <div className="flex gap-2 w-full sm:w-auto">
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="input-field flex-1 sm:w-48"
              placeholder="Search URLs..."
            />
            <select
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value)}
              className="input-field w-auto"
            >
              <option value="">All</option>
              <option value="SAFE">Safe</option>
              <option value="SUSPICIOUS">Suspicious</option>
              <option value="PHISHING">Phishing</option>
            </select>
          </div>
        </div>
        <ScanTable scans={history} type="url" />
      </div>
    </div>
  );
}
