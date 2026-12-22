import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Shield } from "lucide-react";
import ScannerMasterToggle from "./ScannerMasterToggle";
import ScannerRow from "./ScannerRow";

export default function ScannersCard({ allEnabled, scannerConfig, scanners, toggleAllScanners, toggleScanner }) {
  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <Shield className="h-5 w-5" />
          Security Scanners
        </CardTitle>
        <CardDescription>
          Status of installed security scanning tools - Enable or disable scanners for your scans
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <ScannerMasterToggle
          allEnabled={allEnabled}
          scanners={scanners}
          toggleAllScanners={toggleAllScanners}
        />

        <div className="grid grid-cols-1 gap-4">
          {Object.entries(scanners).map(([key, scanner]) => (
            <ScannerRow
              key={key}
              scannerKey={key}
              scanner={scanner}
              scannerConfig={scannerConfig}
              toggleScanner={toggleScanner}
            />
          ))}
        </div>
        <p className="text-sm text-muted-foreground">
          <strong>Note:</strong> Only enabled and installed scanners will be used during security scans.
          Disabled scanners will be skipped. Check the README for installation instructions.
        </p>
      </CardContent>
    </Card>
  );
}
