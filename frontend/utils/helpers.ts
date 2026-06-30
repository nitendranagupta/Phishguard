export function formatDate(dateStr: string): string {
  const date = new Date(dateStr);
  return date.toLocaleDateString("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function getRiskColor(level: string): string {
  switch (level.toUpperCase()) {
    case "PHISHING":
      return "text-red-500";
    case "SUSPICIOUS":
      return "text-yellow-500";
    case "SAFE":
      return "text-green-500";
    default:
      return "text-slate-400";
  }
}

export function getRiskBgColor(level: string): string {
  switch (level.toUpperCase()) {
    case "PHISHING":
      return "bg-red-500/10 border-red-500/30";
    case "SUSPICIOUS":
      return "bg-yellow-500/10 border-yellow-500/30";
    case "SAFE":
      return "bg-green-500/10 border-green-500/30";
    default:
      return "bg-slate-500/10 border-slate-500/30";
  }
}

export function getRiskBadgeColor(level: string): string {
  switch (level.toUpperCase()) {
    case "PHISHING":
      return "bg-red-500/20 text-red-400 border-red-500/30";
    case "SUSPICIOUS":
      return "bg-yellow-500/20 text-yellow-400 border-yellow-500/30";
    case "SAFE":
      return "bg-green-500/20 text-green-400 border-green-500/30";
    default:
      return "bg-slate-500/20 text-slate-400 border-slate-500/30";
  }
}

export function truncateUrl(url: string, maxLen = 50): string {
  if (url.length <= maxLen) return url;
  return url.substring(0, maxLen - 3) + "...";
}
