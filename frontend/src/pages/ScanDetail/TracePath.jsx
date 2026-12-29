const STEP_NAMES = {
  source: "Data comes in",
  source_in_call: "Comes in through a call",
  through: "Passes through",
  through_call: "Passes through a call",
  parameter: "Received by",
  return: "Returned",
  sink_in_call: "Passed on to",
  sink: "Used here",
};

/** The path a cross-file finding followed, from the request to the dangerous call. */
export default function TracePath({ vuln }) {
  const steps = vuln.taint_trace;
  if (!steps?.length) return null;
  return (
    <div data-testid="taint-trace">
      <div className="text-sm font-semibold mb-2">
        How the data gets there{vuln.cross_file ? " (across files)" : ""}
      </div>
      {vuln.verifier_note && <p className="text-sm mb-2">{vuln.verifier_note}</p>}
      <ol className="space-y-2 border-l pl-4">
        {steps.map((step, index) => (
          <li key={`${index}-${step.file_path}-${step.line}`} className="text-sm">
            <span className="text-muted-foreground">{STEP_NAMES[step.kind] ?? step.kind}</span>
            <span className="ml-2 font-mono text-xs break-all">{`${step.file_path}:${step.line}`}</span>
            <pre className="mt-1 text-xs overflow-x-auto">
              <code>{step.code}</code>
            </pre>
          </li>
        ))}
      </ol>
      {vuln.trace_elided > 0 && (
        <p className="text-sm text-muted-foreground mt-2">{vuln.trace_elided} steps in the middle are not shown.</p>
      )}
    </div>
  );
}
