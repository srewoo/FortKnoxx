import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";

export function Section({ children, id, title }) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className="scroll-mt-32 border-t py-10 first:border-t-0 first:pt-0">
      <h2 id={`${id}-title`} className="mb-4 text-2xl font-semibold tracking-tight">{title}</h2>
      <div className="space-y-4 leading-7">{children}</div>
    </section>
  );
}

export function Sub({ children, title }) {
  return (
    <div className="space-y-3 pt-4">
      <h3 className="text-base font-semibold">{title}</h3>
      {children}
    </div>
  );
}

export const Steps = ({ children }) => <ol className="list-decimal space-y-2 pl-5 marker:text-muted-foreground">{children}</ol>;

export const Bullets = ({ children }) => <ul className="list-disc space-y-2 pl-5 marker:text-muted-foreground">{children}</ul>;

export const Code = ({ children }) => <code className="rounded bg-muted px-1.5 py-0.5 text-sm">{children}</code>;

export const CodeBlock = ({ children }) => (
  <pre className="overflow-x-auto rounded-md border bg-muted/50 p-4 text-sm leading-6" tabIndex={0}><code>{children}</code></pre>
);

/** `rows` are arrays of cells; the first cell names the row. */
export function Facts({ caption, head, rows }) {
  return (
    <div className="rounded-md border">
      <Table>
        <caption className="sr-only">{caption}</caption>
        <TableHeader>
          <TableRow>{head.map((h) => <TableHead key={h}>{h}</TableHead>)}</TableRow>
        </TableHeader>
        <TableBody>
          {rows.map(([first, ...rest]) => (
            <TableRow key={first}>
              <TableCell className="whitespace-nowrap align-top font-medium">{first}</TableCell>
              {rest.map((cell, n) => <TableCell key={head[n + 1]} className="align-top">{cell}</TableCell>)}
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
