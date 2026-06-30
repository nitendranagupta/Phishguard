import { getRiskColor, getRiskBgColor } from "@/utils/helpers";

interface RiskCardProps {
  title: string;
  value: string | number;
  subtitle?: string;
  riskLevel?: string;
  icon?: string;
}

export function RiskCard({ title, value, subtitle, riskLevel, icon }: RiskCardProps) {
  const bgClass = riskLevel ? getRiskBgColor(riskLevel) : "bg-slate-800/80 border-slate-700/50";
  const colorClass = riskLevel ? getRiskColor(riskLevel) : "text-slate-200";

  return (
    <div className={`${bgClass} rounded-xl border p-5 transition-all duration-200 hover:scale-[1.02]`}>
      <div className="flex items-start justify-between">
        <div>
          <p className="text-sm text-slate-400 mb-1">{title}</p>
          <p className={`text-3xl font-bold ${colorClass}`}>{value}</p>
          {subtitle && <p className="text-xs text-slate-500 mt-1">{subtitle}</p>}
        </div>
        {icon && <span className="text-2xl opacity-50">{icon}</span>}
      </div>
    </div>
  );
}
