"use client";

import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  AreaChart,
  Area,
} from "recharts";

const PIE_COLORS = {
  safe: "#22c55e",
  suspicious: "#eab308",
  phishing: "#ef4444",
};

interface ThreatPieChartProps {
  data: { name: string; value: number }[];
}

export function ThreatPieChart({ data }: ThreatPieChartProps) {
  const colorMap: Record<string, string> = {
    safe: PIE_COLORS.safe,
    suspicious: PIE_COLORS.suspicious,
    phishing: PIE_COLORS.phishing,
  };

  return (
    <div className="card">
      <h3 className="text-sm font-medium text-slate-400 mb-4 uppercase tracking-wider">
        Threat Distribution
      </h3>
      <ResponsiveContainer width="100%" height={280}>
        <PieChart>
          <Pie
            data={data}
            cx="50%"
            cy="50%"
            innerRadius={60}
            outerRadius={100}
            paddingAngle={4}
            dataKey="value"
          >
            {data.map((entry, index) => (
              <Cell
                key={`cell-${index}`}
                fill={colorMap[entry.name.toLowerCase()] || PIE_COLORS.safe}
              />
            ))}
          </Pie>
          <Tooltip
            contentStyle={{
              backgroundColor: "#1e293b",
              border: "1px solid #334155",
              borderRadius: "8px",
            }}
          />
          <Legend />
        </PieChart>
      </ResponsiveContainer>
    </div>
  );
}

interface DailyBarChartProps {
  data: Array<{ date: string; url_scans: number; email_scans: number }>;
}

export function DailyBarChart({ data }: DailyBarChartProps) {
  return (
    <div className="card">
      <h3 className="text-sm font-medium text-slate-400 mb-4 uppercase tracking-wider">
        Daily Scan Activity
      </h3>
      <ResponsiveContainer width="100%" height={280}>
        <BarChart data={data}>
          <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
          <XAxis
            dataKey="date"
            stroke="#64748b"
            tick={{ fontSize: 12 }}
            tickFormatter={(val) => val.slice(5)}
          />
          <YAxis stroke="#64748b" tick={{ fontSize: 12 }} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#1e293b",
              border: "1px solid #334155",
              borderRadius: "8px",
            }}
          />
          <Legend />
          <Bar dataKey="url_scans" name="URL Scans" fill="#3b82f6" radius={[4, 4, 0, 0]} />
          <Bar dataKey="email_scans" name="Email Scans" fill="#8b5cf6" radius={[4, 4, 0, 0]} />
        </BarChart>
      </ResponsiveContainer>
    </div>
  );
}

interface TrendChartProps {
  data: Array<{ date: string; total: number }>;
}

export function TrendChart({ data }: TrendChartProps) {
  return (
    <div className="card">
      <h3 className="text-sm font-medium text-slate-400 mb-4 uppercase tracking-wider">
        Scan Trend (7 Days)
      </h3>
      <ResponsiveContainer width="100%" height={280}>
        <AreaChart data={data}>
          <defs>
            <linearGradient id="colorTotal" x1="0" y1="0" x2="0" y2="1">
              <stop offset="5%" stopColor="#3b82f6" stopOpacity={0.3} />
              <stop offset="95%" stopColor="#3b82f6" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="#334155" />
          <XAxis
            dataKey="date"
            stroke="#64748b"
            tick={{ fontSize: 12 }}
            tickFormatter={(val) => val.slice(5)}
          />
          <YAxis stroke="#64748b" tick={{ fontSize: 12 }} />
          <Tooltip
            contentStyle={{
              backgroundColor: "#1e293b",
              border: "1px solid #334155",
              borderRadius: "8px",
            }}
          />
          <Area
            type="monotone"
            dataKey="total"
            name="Total Scans"
            stroke="#3b82f6"
            fill="url(#colorTotal)"
            strokeWidth={2}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
