"use client";

import { useEffect, useState } from "react";
import { reportsApi, ReportItem } from "@/services/api";
import { formatDate } from "@/utils/helpers";

export default function ReportsPage() {
  const [reports, setReports] = useState<ReportItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [generating, setGenerating] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);

  useEffect(() => {
    loadReports();
  }, []);

  const loadReports = async () => {
    try {
      const res = await reportsApi.getAll();
      setReports(res.data);
    } catch {
      // silently fail
    }
    setLoading(false);
  };

  const handleGenerate = async () => {
    setGenerating(true);
    try {
      const res = await reportsApi.generate();
      const newReport: ReportItem = {
        id: res.data.id,
        report_type: "scan_summary",
        report_data: res.data.report,
        created_at: new Date().toISOString(),
      };
      setReports([newReport, ...reports]);
    } catch {
      // silently fail
    }
    setGenerating(false);
  };

  const handleDownloadPdf = async (reportId: string) => {
    setDownloadingId(reportId);
    try {
      const res = await reportsApi.downloadPdf(reportId);
      const blob = new Blob([res.data as BlobPart], { type: "application/pdf" });
      const url = window.URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `phishguard-report-${reportId.slice(0, 8)}.pdf`;
      document.body.appendChild(a);
      a.click();
      window.URL.revokeObjectURL(url);
      document.body.removeChild(a);
    } catch {
      // silently fail
    }
    setDownloadingId(null);
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="animate-spin rounded-full h-8 w-8 border-t-2 border-b-2 border-primary-500" />
      </div>
    );
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-8">
        <div>
          <h1 className="text-2xl font-bold text-white">Reports</h1>
          <p className="text-slate-400 mt-1">Generate and view security reports</p>
        </div>
        <button onClick={handleGenerate} disabled={generating} className="btn-primary">
          {generating ? "Generating..." : "Generate Report"}
        </button>
      </div>

      {reports.length === 0 ? (
        <div className="card text-center py-12">
          <p className="text-4xl mb-3">&#x1F4CB;</p>
          <p className="text-slate-400">No reports yet. Generate your first report to see it here.</p>
        </div>
      ) : (
        <div className="space-y-6">
          {reports.map((report) => {
            const data = report.report_data;
            const summary = data?.summary as Record<string, number> | undefined;
            return (
              <div key={report.id} className="card">
                <div className="flex items-center justify-between mb-4">
                  <div>
                    <h3 className="text-lg font-semibold text-white capitalize">
                      {report.report_type.replace(/_/g, " ")} Report
                    </h3>
                    <p className="text-sm text-slate-500">
                      {formatDate(report.created_at)}
                    </p>
                  </div>
                  <button
                    onClick={() => handleDownloadPdf(report.id)}
                    disabled={downloadingId === report.id}
                    className="btn-outline text-sm"
                  >
                    {downloadingId === report.id ? "Downloading..." : "Download PDF"}
                  </button>
                </div>

                {summary && (
                  <div className="grid grid-cols-2 md:grid-cols-4 gap-4 mb-4">
                    <div className="bg-slate-900/50 rounded-lg p-3 text-center">
                      <p className="text-xs text-slate-500 mb-1">URL Scans</p>
                      <p className="text-xl font-bold text-white">{summary.total_url_scans || 0}</p>
                    </div>
                    <div className="bg-slate-900/50 rounded-lg p-3 text-center">
                      <p className="text-xs text-slate-500 mb-1">Email Scans</p>
                      <p className="text-xl font-bold text-white">{summary.total_email_scans || 0}</p>
                    </div>
                    <div className="bg-slate-900/50 rounded-lg p-3 text-center">
                      <p className="text-xs text-slate-500 mb-1">Safe</p>
                      <p className="text-xl font-bold text-green-400">
                        {(summary.safe_urls || 0) + (summary.safe_emails || 0)}
                      </p>
                    </div>
                    <div className="bg-slate-900/50 rounded-lg p-3 text-center">
                      <p className="text-xs text-slate-500 mb-1">Threats</p>
                      <p className="text-xl font-bold text-red-400">
                        {(summary.phishing_urls || 0) + (summary.phishing_emails || 0)}
                      </p>
                    </div>
                  </div>
                )}

                {data?.user && (
                  <div className="text-xs text-slate-500">
                    Generated by {data.user as string} ({data.email as string})
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
