import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { TabsContent } from "@/components/ui/tabs";
import ScanCard from "./ScanCard";

export default function ScanHistoryTab({ deleteScan, navigate, scans }) {
  return (
    <TabsContent value="scans" className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle>Scan History</CardTitle>
          <CardDescription>View all security scans for this repository</CardDescription>
        </CardHeader>
        <CardContent>
          {scans.length === 0 ? (
            <div className="text-center py-12 text-muted-foreground" data-testid="no-scans">
              No scans yet. Click "Start Scan" to begin.
            </div>
          ) : (
            <div className="space-y-4">
              {scans.map((scan) => (
                <ScanCard key={scan.id} deleteScan={deleteScan} navigate={navigate} scan={scan} />
              ))}
            </div>
          )}
        </CardContent>
      </Card>
    </TabsContent>
  );
}
