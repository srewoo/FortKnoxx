import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";

export default function ScannerMasterToggle({ allEnabled, scanners, toggleAllScanners }) {
  return (
    <>
      {/* Master Enable/Disable Toggle */}
      <div className="flex items-center justify-between p-4 bg-primary/5 border-2 border-primary/20 rounded-lg">
        <div className="flex-1">
          <div className="flex items-center gap-3">
            <div className="font-semibold text-lg">Master Control</div>
            <Badge variant="outline" className="text-xs">
              {Object.keys(scanners).filter(k => scanners[k].installed).length} Installed
            </Badge>
          </div>
          <div className="text-sm text-muted-foreground mt-1">
            Enable or disable all installed scanners at once
          </div>
        </div>
        <div className="flex items-center gap-3">
          <span className="text-sm font-medium">
            {allEnabled ? "All Enabled" : "Some Disabled"}
          </span>
          <Switch
            checked={allEnabled}
            onCheckedChange={toggleAllScanners}
          />
        </div>
      </div>
    </>
  );
}
