import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { TabsContent } from "@/components/ui/tabs";
import { getOwaspCategoryName } from "@/lib/format";

export default function SecurityAnalysisTab({ stats }) {
  return (
    <TabsContent value="analysis">
      {stats ? (
        <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
          <Card>
            <CardHeader>
              <CardTitle>Severity Distribution</CardTitle>
            </CardHeader>
            <CardContent className="space-y-4">
              {Object.entries(stats.severity_distribution || {}).map(([severity, count]) => (
                <div key={severity} className="space-y-2">
                  <div className="flex justify-between">
                    <span className="capitalize font-medium">{severity}</span>
                    <span className="font-bold">{count}</span>
                  </div>
                  <Progress value={stats.total_vulnerabilities > 0 ? (count / stats.total_vulnerabilities) * 100 : 0} />
                </div>
              ))}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>OWASP Top 10 Distribution</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              {Object.entries(stats.owasp_distribution || {}).map(([category, count]) => (
                <div key={category} className="flex justify-between items-center">
                  <span className="text-sm font-medium">{getOwaspCategoryName(category)}</span>
                  <Badge>{count}</Badge>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      ) : (
        <Card>
          <CardContent className="py-12 text-center text-muted-foreground">
            No analysis data available. Run a scan first.
          </CardContent>
        </Card>
      )}
    </TabsContent>
  );
}
