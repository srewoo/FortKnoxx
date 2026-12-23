import React, { useEffect, useState } from "react";
import axios from "axios";
import { ChevronDown, ChevronRight, HelpCircle } from "lucide-react";
import FindingDecision from "@/components/FindingDecision";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

const API = `${process.env.REACT_APP_BACKEND_URL}/api`;

/**
 * Leads held back by the evidence gate, each with the reason. Collapsed by default so they
 * stay visible without diluting the evidence-backed list above.
 */
export default function ReviewFindingsPanel({ scanId, version = 0, onDecided }) {
  const [items, setItems] = useState([]);
  const [open, setOpen] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let cancelled = false;
    axios
      .get(`${API}/vulnerabilities/${scanId}/review`)
      .then((resp) => !cancelled && setItems(resp.data || []))
      .catch(() => !cancelled && setError("Could not load findings that need review."));
    return () => {
      cancelled = true;
    };
  }, [scanId, version]);

  if (!items.length && !error) return null;

  return (
    <Card className="mt-6" data-testid="review-findings">
      <CardHeader>
        <button
          type="button"
          className="flex items-center gap-2 text-left"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-controls="review-findings-list"
        >
          {open ? <ChevronDown className="h-4 w-4" aria-hidden="true" /> : <ChevronRight className="h-4 w-4" aria-hidden="true" />}
          <CardTitle className="flex items-center gap-2">
            <HelpCircle className="h-5 w-5" aria-hidden="true" /> Needs review ({items.length})
          </CardTitle>
        </button>
        <CardDescription>
          Probably not real problems: unused packages, name matches, unverified leads, and findings
          marked as not an issue. Not counted in the score or reports until someone confirms them.
        </CardDescription>
      </CardHeader>
      {error && <CardContent className="text-sm text-destructive" role="alert">{error}</CardContent>}
      {open && (
        <CardContent>
          <ul id="review-findings-list" className="space-y-2">
            {items.map((v) => (
              <li key={v.id} className="rounded border p-3 text-sm">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge variant="outline">{v.severity}</Badge>
                  <Badge variant="outline">{v.detected_by}</Badge>
                  <span className="font-medium">{v.title}</span>
                </div>
                <div className="mt-1 text-muted-foreground">
                  {v.package ? `${v.package} ${v.installed_version || ""}` : `${v.file_path}:${v.line_start}`} · {v.review_reason}
                </div>
                <div className="mt-2">
                  <FindingDecision finding={v} onDecided={onDecided} />
                </div>
              </li>
            ))}
          </ul>
        </CardContent>
      )}
    </Card>
  );
}
