import { Card, CardContent } from "@/components/ui/card";
import { Progress } from "@/components/ui/progress";
import { Clock } from "lucide-react";

export default function ScanProgressBanner({ repository }) {
  return (
    <>
      {repository?.scan_status === "scanning" && (
        <Card className="border-blue-500 bg-blue-50 dark:bg-blue-950">
          <CardContent className="py-6">
            <div className="flex items-center gap-4">
              <Clock className="h-8 w-8 text-blue-500 animate-spin" />
              <div className="flex-1">
                <h3 className="text-lg font-semibold text-blue-700 dark:text-blue-300">Security Scan in Progress</h3>
                <p className="text-sm text-blue-600 dark:text-blue-400">
                  Running comprehensive security analysis with 31 professional scanning tools across all code, dependencies, secrets, and infrastructure...
                </p>
                <Progress value={33} className="mt-2" />
              </div>
            </div>
          </CardContent>
        </Card>
      )}
    </>
  );
}
