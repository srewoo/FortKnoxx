import { useState } from "react";
import { AlertTriangle } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { byPackage, failureText, originText, ORIGINS } from "@/pages/Images/imageText";

function Fact({ children, label }) {
  return (
    <div className="space-y-0.5">
      <dt className="text-xs text-muted-foreground">{label}</dt>
      <dd className="font-mono text-xs break-all">{children ?? "Not recorded"}</dd>
    </div>
  );
}

function ImageFacts({ image, scan }) {
  return (
    <Card data-testid="image-facts">
      <CardHeader>
        <CardTitle>Image</CardTitle>
        <CardDescription>A tag is a name that can move. The digest is what was read in this scan.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <dl className="grid gap-3 md:grid-cols-2">
          <Fact label="Asked for">{image.reference}</Fact>
          <Fact label="Digest the registry served">{image.digest ?? (scan.status === "completed" ? "Not reported by the registry" : "Not scanned")}</Fact>
          <Fact label="Image id">{image.image_id}</Fact>
          <Fact label="Operating system">{image.os}</Fact>
        </dl>
        {image.os_end_of_life && (
          <p className="flex items-center gap-2 text-sm"><AlertTriangle className="h-4 w-4 shrink-0" />This operating system release no longer gets security fixes, so new flaws in it will not be listed as fixable.</p>
        )}
        {scan.status === "failed" && (
          <p className="text-sm text-destructive" role="alert" data-testid="image-failed">
            The image was not scanned: {image.failure ? failureText(image.failure) : scan.error_message ?? "no reason was recorded"}. This is not a clean result.
          </p>
        )}
      </CardContent>
    </Card>
  );
}

/** Findings of an image scan grouped by package, with installed and fixed versions. */
export default function PackagesTab({ detail, scan }) {
  const [origin, setOrigin] = useState("all");
  const image = scan?.image ?? {};
  const all = detail.vulnerabilities ?? [];
  const groups = byPackage(all, origin);
  const ended = scan?.status === "completed";
  return (
    <div className="space-y-6" data-testid="packages-tab">
      <ImageFacts image={image} scan={scan ?? {}} />
      <div className="space-y-3">
        <div role="group" aria-label="Kind of package" className="flex flex-wrap gap-2">
          {ORIGINS.map((choice) => (
            <button key={choice.id} type="button" aria-pressed={origin === choice.id} onClick={() => setOrigin(choice.id)}
              className={`min-h-8 rounded-md border px-3 text-sm ${origin === choice.id ? "border-primary font-medium" : "text-muted-foreground"}`} data-testid={`origin-${choice.id}`}>
              {choice.label}
            </button>
          ))}
        </div>
        <p className="text-xs text-muted-foreground">System packages come from the operating system in the image; application packages were installed by a language&apos;s package manager. Which layers came from a base image is not known.</p>
        {groups.length === 0 ? (
          <p className="text-sm" data-testid="packages-none">
            {!ended ? "No package is listed because this scan did not end with a report." : all.length === 0 ? "No known flaw was reported for the packages in this image. Flaws published later, and software installed without a package manager, are not covered." : "No package of this kind has a reported flaw."}
          </p>
        ) : (
          <Table>
            <TableHeader>
              <TableRow><TableHead>Package</TableHead><TableHead>Installed</TableHead><TableHead>Fixed in</TableHead><TableHead>Kind</TableHead><TableHead>Known flaws</TableHead></TableRow>
            </TableHeader>
            <TableBody>
              {groups.map((group) => (
                <TableRow key={group.key} data-testid={`package-${group.package}`}>
                  <TableCell className="font-medium break-all">{group.package}<div className="font-mono text-xs font-normal text-muted-foreground break-all">{group.where}</div></TableCell>
                  <TableCell className="font-mono text-xs">{group.installed}</TableCell>
                  <TableCell className="font-mono text-xs">{group.fixed.length ? group.fixed.join(" or ") : "No fixed version reported"}</TableCell>
                  <TableCell>{originText(group.origin)}</TableCell>
                  <TableCell>
                    <ul className="space-y-0.5 text-xs">
                      {group.findings.map((finding) => <li key={finding.id}><span className="font-mono">{finding.cve_id ?? finding.title}</span> · {finding.severity}</li>)}
                    </ul>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
        <p className="text-xs text-muted-foreground">Decide on a finding in the Findings tab.</p>
      </div>
    </div>
  );
}
