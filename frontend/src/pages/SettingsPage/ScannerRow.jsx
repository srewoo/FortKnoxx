import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";

export default function ScannerRow({ scannerKey, scanner, scannerConfig, toggleScanner }) {
  return (
    <div className="flex items-center justify-between p-4 border rounded-lg">
      <div className="flex-1">
        <div className="flex items-center gap-3">
          <div className="font-medium">{scanner.name}</div>
          <Badge variant={scanner.installed ? "default" : "destructive"} className="text-xs">
            {scanner.installed ? "Installed" : "Not Installed"}
          </Badge>
        </div>
        <div className="text-sm text-muted-foreground mt-1">{scanner.type}</div>
      </div>
      <div className="flex items-center gap-3">
        <span className="text-sm text-muted-foreground">
          {scannerConfig[scannerKey] ? "Enabled" : "Disabled"}
        </span>
        <Switch
          checked={scannerConfig[scannerKey] || false}
          onCheckedChange={() => toggleScanner(scannerKey)}
          disabled={!scanner.installed}
        />
      </div>
    </div>
  );
}
