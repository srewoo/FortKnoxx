import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Github, Link2 } from "lucide-react";

export default function QuickSetupBanner({ gitIntegrations, loading, navigate, repositories }) {
  return (
    <>
      {/* Quick Setup Banner for New Users */}
      {gitIntegrations.length === 0 && repositories.length === 0 && !loading && (
        <Card className="border-dashed border-2 bg-muted/30">
          <CardContent className="py-6">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-4">
                <div className="h-12 w-12 rounded-full bg-primary/10 flex items-center justify-center">
                  <Github className="h-6 w-6 text-primary" />
                </div>
                <div>
                  <h3 className="font-semibold">Connect Your Git Provider</h3>
                  <p className="text-sm text-muted-foreground">
                    Connect GitHub or GitLab to easily scan your repositories
                  </p>
                </div>
              </div>
              <Button onClick={() => navigate("/settings")}>
                <Link2 className="h-4 w-4 mr-2" />
                Connect Now
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
    </>
  );
}
