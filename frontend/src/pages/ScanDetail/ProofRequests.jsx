const LABELS = { baseline: "Normal request", control: "For comparison", attack: "Attack", read_back: "Check afterwards", setup: "Preparation", cleanup: "Clean-up" };

// The requests that prove a finding, with every login detail masked by the server.
export default function ProofRequests({ bundle }) {
  if (!bundle?.chain?.length) return null;
  return (
    <div>
      <div className="text-sm font-semibold mb-2">Requests that prove it</div>
      <ol className="space-y-1 text-sm">
        {bundle.chain.map((step, index) => (
          <li key={`${step.label}-${index}`} className="break-all">
            <span className="text-muted-foreground">{LABELS[step.label] ?? step.label} as {step.identity}:</span>{" "}
            <code className="text-xs">{step.method} {step.url}</code> → {step.status ?? "no answer"}
          </li>
        ))}
      </ol>
      {bundle.reproduce && <pre className="mt-3 overflow-x-auto rounded-lg bg-muted p-4 text-xs"><code>{bundle.reproduce}</code></pre>}
    </div>
  );
}
