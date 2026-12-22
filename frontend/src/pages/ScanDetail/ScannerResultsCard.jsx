import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { formatScannerName } from "@/lib/format";
import { Shield } from "lucide-react";

export default function ScannerResultsCard({ filterScanner, scan, setFilterScanner }) {
  return (
    <>
      {scan?.scan_results && Object.keys(scan.scan_results).length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5" />
              Scanner Results
            </CardTitle>
            <CardDescription>Issues found by each security scanner</CardDescription>
          </CardHeader>
          <CardContent>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
              {Object.entries(scan.scan_results).map(([scanner, count]) => {
                const isSelected = filterScanner.includes(scanner);
                return (
                  <div
                    key={scanner}
                    className={`flex items-center justify-between p-3 border-2 rounded-lg transition-all ${count > 0 ? 'cursor-pointer hover:border-primary hover:shadow-md' : 'opacity-50'
                      } ${isSelected ? 'border-primary bg-primary/10' : ''}`}
                    onClick={() => {
                      if (count > 0) {
                        setFilterScanner(prev =>
                          isSelected
                            ? prev.filter(s => s !== scanner)
                            : [...prev, scanner]
                        );
                      }
                    }}
                  >
                    <div className="font-medium">{formatScannerName(scanner)}</div>
                    <Badge variant={count > 0 ? "default" : "secondary"}>{count}</Badge>
                  </div>
                );
              })}
            </div>
            {filterScanner.length > 0 && (
              <div className="mt-4 flex items-center gap-2 flex-wrap">
                <span className="text-sm text-muted-foreground">Filtered by:</span>
                {filterScanner.map(scanner => (
                  <Badge key={scanner} variant="outline" className="text-sm">
                    {formatScannerName(scanner)}
                    <button
                      onClick={(e) => {
                        e.stopPropagation();
                        setFilterScanner(prev => prev.filter(s => s !== scanner));
                      }}
                      className="ml-1 hover:text-destructive"
                    >
                      ×
                    </button>
                  </Badge>
                ))}
                <Button
                  variant="ghost"
                  size="sm"
                  onClick={() => setFilterScanner([])}
                  className="h-6 px-2 text-xs"
                >
                  Clear all
                </Button>
              </div>
            )}
          </CardContent>
        </Card>
      )}
    </>
  );
}
