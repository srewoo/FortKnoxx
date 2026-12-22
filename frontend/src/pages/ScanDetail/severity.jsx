import { AlertTriangle, CheckCircle, XCircle } from "lucide-react";

export const getSeverityColor = (severity) => {
  switch (severity?.toLowerCase()) {
    case "critical": return "destructive";
    case "high": return "destructive";
    case "medium": return "default";
    case "low": return "secondary";
    default: return "outline";
  }
};

export const getSeverityIcon = (severity) => {
  switch (severity?.toLowerCase()) {
    case "critical": return <XCircle className="h-5 w-5 text-red-500" />;
    case "high": return <AlertTriangle className="h-5 w-5 text-orange-500" />;
    case "medium": return <AlertTriangle className="h-5 w-5 text-yellow-500" />;
    case "low": return <CheckCircle className="h-5 w-5 text-blue-500" />;
    default: return null;
  }
};
