import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { CheckCircle, Trash2, XCircle } from "lucide-react";

// error: undefined = not checked yet, null = checked and valid, string = why it was refused.
function Status({ configured, emptyText, error, id, optional }) {
  if (error) {
    return (
      <p id={`${id}-status`} role="alert" className="flex items-center gap-2 text-sm text-red-600">
        <XCircle className="h-4 w-4 shrink-0" /> {error}
      </p>
    );
  }
  return (
    <p id={`${id}-status`} className="flex items-center gap-2 text-sm">
      {configured ? (
        <><CheckCircle className="h-4 w-4 text-green-500" /> {error === null ? "Verified just now" : "Configured"}</>
      ) : (
        <><XCircle className={`h-4 w-4 ${optional ? "text-gray-400" : "text-red-500"}`} /> {emptyText}</>
      )}
    </p>
  );
}

export default function SecretField({
  configured,
  emptyText = "Not configured",
  error,
  id,
  label,
  onChange,
  onDelete,
  optional = false,
  placeholder,
  value,
}) {
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      <div className="flex gap-2">
        <Input
          id={id}
          type="password"
          autoComplete="new-password"
          placeholder={configured ? "••••••••••••••••" : placeholder}
          value={value}
          onChange={(e) => onChange(e.target.value)}
          aria-invalid={Boolean(error)}
          aria-describedby={`${id}-status`}
          className="flex-1"
        />
        {configured && (
          <Button variant="destructive" size="icon" onClick={onDelete} aria-label={`Delete ${label}`}>
            <Trash2 className="h-4 w-4" />
          </Button>
        )}
      </div>
      <Status configured={configured} emptyText={emptyText} error={error} id={id} optional={optional} />
    </div>
  );
}
