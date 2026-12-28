import { useState } from "react";
import axios from "axios";
import { Link, useParams } from "react-router-dom";
import { Container } from "lucide-react";
import PageState, { EmptyState } from "@/components/states/PageState";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { API } from "@/lib/api";
import { Can } from "@/lib/auth";
import { getErrorMessage } from "@/lib/errors";
import { describeStatus } from "@/lib/status";
import useResource from "@/lib/useResource";
import ImageRows from "./ImageRows";

function ScanForm({ onStarted, registries, url }) {
  const [reference, setReference] = useState("");
  const [state, setState] = useState({ busy: false, error: "", said: "" });
  const start = async (event) => {
    event.preventDefault();
    setState({ busy: true, error: "", said: "" });
    try {
      const { data } = await axios.post(url, { reference: reference.trim() });
      setReference("");
      setState({ busy: false, error: "", said: `Queued: ${data.reference}` });
      onStarted();
    } catch (error) {
      setState({ busy: false, error: getErrorMessage(error), said: "" });
    }
  };
  return (
    <form onSubmit={start} className="space-y-2" aria-label="Scan an image">
      <Label htmlFor="image-reference">Image to scan</Label>
      <div className="flex flex-wrap gap-2">
        <Input id="image-reference" className="max-w-xl flex-1 font-mono" value={reference} onChange={(e) => setReference(e.target.value)}
          placeholder="ghcr.io/owner/image:tag" autoComplete="off" spellCheck={false} data-testid="image-reference" />
        <Button type="submit" disabled={state.busy || !reference.trim()} data-testid="scan-image">
          <Container className="mr-2 h-4 w-4" />Scan an image
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        The image is downloaded from its registry and read; nothing in it is run. Public images only. This server asks these registries: <span className="font-mono">{registries.join(", ") || "none"}</span>.
      </p>
      {state.said && <p className="text-sm" role="status" data-testid="image-said">{state.said}</p>}
      {state.error && <p className="text-sm text-destructive" role="alert" data-testid="image-error">{state.error}</p>}
    </form>
  );
}

const anyRunning = (data) => (data?.data ?? []).some((row) => describeStatus(row.status).running);

/** Container images scanned for one repository (ADR-032). */
export default function Images() {
  const { repoId } = useParams();
  const url = `${API}/repositories/${repoId}/images/scans`;
  const resource = useResource(url, { pollMs: 5000, poll: anyRunning });
  const off = resource.status === 404;
  return (
    <div className="space-y-6" data-testid="images-page">
      <div>
        <Link className="text-sm underline" to={`/repository/${repoId}`}>← Back to the repository</Link>
        <h1 className="mt-3 text-3xl font-bold tracking-tight">Container images</h1>
        <p className="mt-2 text-muted-foreground">Known flaws in the packages an image ships, listed against the digest the registry served.</p>
      </div>
      {off ? (
        <p className="text-sm" data-testid="images-off">
          Image scanning is switched off on this server, or this repository is not one you can see. An operator turns it on by adding <span className="font-mono">image_scan</span> to <span className="font-mono">FORTKNOXX_EXPERIMENTAL</span>.
        </p>
      ) : (
        <PageState resource={resource} what="The image scans" notClean="This does not mean that no image has findings.">
          {(listing) => {
            const rows = Array.isArray(listing?.data) ? listing.data : [];
            const total = listing?.meta?.total;
            return (
              <>
                <Can permission="scan:start">
                  <ScanForm onStarted={resource.reload} registries={listing?.meta?.registries ?? []} url={url} />
                </Can>
                {rows.length === 0
                  ? <EmptyState title="No image has been scanned for this repository">Give the name of an image this repository builds or runs on, with its tag or digest.</EmptyState>
                  : <ImageRows rows={rows} />}
                {typeof total === "number" && total > rows.length && <p className="text-sm text-muted-foreground" data-testid="images-shown">Showing the newest {rows.length} of {total}.</p>}
              </>
            );
          }}
        </PageState>
      )}
    </div>
  );
}
