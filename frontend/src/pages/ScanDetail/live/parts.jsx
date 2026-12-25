import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";

export const NOT_RECORDED = "Not recorded";

/** One block of the Run tab. */
export function Block({ children, description, testId, title }) {
  return (
    <Card data-testid={testId}>
      <CardHeader>
        <CardTitle className="text-lg">{title}</CardTitle>
        {description && <CardDescription>{description}</CardDescription>}
      </CardHeader>
      <CardContent className="space-y-3">{children}</CardContent>
    </Card>
  );
}

/** "200 of 450" when the server cut a list, so a short list never reads as the whole of it. */
export function Shown({ list, total }) {
  if (!total || total <= list.length) return null;
  return <p className="text-xs text-muted-foreground" data-testid="shown-of">Showing {list.length} of {total}.</p>;
}

/** Text from the server or the target, as text. A missing value says so. */
export const said = (value) => (value === null || value === undefined || value === "" ? NOT_RECORDED : String(value));
