"use client";

import { useEffect, useState } from "react";
import { useAuth } from "@/components/AuthProvider";
import { dashboardApi, DashboardStats } from "@/services/api";
import { RiskCard } from "@/components/RiskCard";
import { ThreatPieChart, DailyBarChart, TrendChart } from "@/components/Charts";

export default function DashboardPage() {
  const { user } = useAuth();
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    const fetchStats = async () => {
      try {
        const res = await dashboardApi.getStats();
        setStats(res.data);
      } catch {
        // silently fail
      }
      setLoading(false);
    };
    fetchStats();
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center min-h-[60vh]">
        <div className="animate-spin rounded-full h-8 w-8 border-t-2 border-b-2 border-primary-500" />
      </div>
    );
  }

  const pieData = stats?.threat_distribution
    ? [
        { name: "Safe", value: stats.threat_distribution.safe },
        { name: "Suspicious", value: stats.threat_distribution.suspicious },
        { name: "Phishing", value: stats.threat_distribution.phishing },
      ]
    : [];

  return (
    <div>
      <div className="mb-8">
        <h1 className="text-2xl font-bold text-white">
          Welcome back, {user?.name?.split(" ")[0]}
        </h1>
        <p className="text-slate-400 mt-1">Here&apos;s your security overview</p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4 mb-8">
        <RiskCard
          title="Total Scans"
          value={stats?.total_scans || 0}
          subtitle="All time"
          icon="🔍"
        />
        <RiskCard
          title="Safe"
          value={stats?.threat_distribution?.safe || 0}
          riskLevel="SAFE"
          subtitle="No threats detected"
        />
        <RiskCard
          title="Suspicious"
          value={stats?.threat_distribution?.suspicious || 0}
          riskLevel="SUSPICIOUS"
          subtitle="Needs attention"
        />
        <RiskCard
          title="Phishing"
          value={stats?.threat_distribution?.phishing || 0}
          riskLevel="PHISHING"
          subtitle="Confirmed threats"
        />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 mb-8">
        {pieData.length > 0 && <ThreatPieChart data={pieData} />}
        {stats?.daily_scans && <DailyBarChart data={stats.daily_scans} />}
      </div>

      {stats?.daily_scans && (
        <div className="mb-8">
          <TrendChart
            data={stats.daily_scans.map((d) => ({
              date: d.date,
              total: d.total,
            }))}
          />
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="card">
          <h3 className="text-sm font-medium text-slate-400 mb-4 uppercase tracking-wider">
            URL Scan Stats
          </h3>
          <div className="space-y-3">
            <div className="flex justify-between">
              <span className="text-slate-400">Total</span>
              <span className="text-white font-medium">{stats?.url_stats?.total || 0}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Safe</span>
              <span className="text-green-400 font-medium">{stats?.url_stats?.safe || 0}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Suspicious</span>
              <span className="text-yellow-400 font-medium">{stats?.url_stats?.suspicious || 0}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Phishing</span>
              <span className="text-red-400 font-medium">{stats?.url_stats?.phishing || 0}</span>
            </div>
          </div>
        </div>

        <div className="card">
          <h3 className="text-sm font-medium text-slate-400 mb-4 uppercase tracking-wider">
            Email Scan Stats
          </h3>
          <div className="space-y-3">
            <div className="flex justify-between">
              <span className="text-slate-400">Total</span>
              <span className="text-white font-medium">{stats?.email_stats?.total || 0}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Safe</span>
              <span className="text-green-400 font-medium">{stats?.email_stats?.safe || 0}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Suspicious</span>
              <span className="text-yellow-400 font-medium">{stats?.email_stats?.suspicious || 0}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-slate-400">Phishing</span>
              <span className="text-red-400 font-medium">{stats?.email_stats?.phishing || 0}</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
