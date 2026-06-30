import { getRiskBadgeColor, formatDate, truncateUrl } from "@/utils/helpers";

interface ScanTableProps {
  scans: Array<{
    id: string;
    url?: string;
    email_content?: string;
    risk_score: number;
    risk_level?: string;
    classification?: string;
    created_at: string;
  }>;
  type: "url" | "email";
  onView?: (id: string) => void;
}

export function ScanTable({ scans, type, onView }: ScanTableProps) {
  if (scans.length === 0) {
    return (
      <div className="text-center py-12 text-slate-500">
        <p className="text-4xl mb-3">🔍</p>
        <p>No scans found. Start scanning to see results here.</p>
      </div>
    );
  }

  return (
    <div className="overflow-x-auto">
      <table className="w-full">
        <thead>
          <tr className="border-b border-slate-700/50 text-left">
            <th className="py-3 px-4 text-xs font-medium text-slate-400 uppercase tracking-wider">
              {type === "url" ? "URL" : "Content"}
            </th>
            <th className="py-3 px-4 text-xs font-medium text-slate-400 uppercase tracking-wider">
              Risk Score
            </th>
            <th className="py-3 px-4 text-xs font-medium text-slate-400 uppercase tracking-wider">
              Status
            </th>
            <th className="py-3 px-4 text-xs font-medium text-slate-400 uppercase tracking-wider">
              Date
            </th>
          </tr>
        </thead>
        <tbody>
          {scans.map((scan) => {
            const level = scan.risk_level || scan.classification || "UNKNOWN";
            const badge = getRiskBadgeColor(level);
            return (
              <tr
                key={scan.id}
                onClick={() => onView && onView(scan.id)}
                className="border-b border-slate-800 hover:bg-slate-800/50 transition-colors cursor-pointer"
              >
                <td className="py-3 px-4 text-sm text-slate-300 max-w-xs truncate">
                  {type === "url"
                    ? truncateUrl(scan.url || "", 60)
                    : truncateUrl(scan.email_content || "", 60)}
                </td>
                <td className="py-3 px-4">
                  <div className="flex items-center gap-2">
                    <div className="w-16 h-1.5 bg-slate-700 rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all ${
                          scan.risk_score > 60
                            ? "bg-red-500"
                            : scan.risk_score > 30
                            ? "bg-yellow-500"
                            : "bg-green-500"
                        }`}
                        style={{ width: `${scan.risk_score}%` }}
                      />
                    </div>
                    <span className="text-sm text-slate-400">{scan.risk_score}</span>
                  </div>
                </td>
                <td className="py-3 px-4">
                  <span className={`px-2.5 py-0.5 rounded-full text-xs font-medium border ${badge}`}>
                    {level}
                  </span>
                </td>
                <td className="py-3 px-4 text-sm text-slate-500">
                  {formatDate(scan.created_at)}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
