import { useState } from "react";
import { ChevronDown, Download, Send } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuLabel, DropdownMenuSeparator, DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useAuth } from "@/lib/auth";
import { downloadFile } from "@/lib/download";
import { exportChoices } from "./exportChoices";
import SendToDefectDojo from "./SendToDefectDojo";

/** Downloads one choice and says what happened in a sentence. */
export async function runExport(choice, scan) {
  try {
    const name = await downloadFile(choice.url(scan), choice.fileName(scan), { params: choice.params?.(scan) });
    return { ok: true, text: `Saved ${name}.` };
  } catch (error) {
    return { ok: false, text: `${choice.label} was not downloaded. ${error.message}` };
  }
}

/** Every way a scan leaves FortKnoxx, in one place in the scan header. */
export default function ExportMenu({ scan }) {
  const { can } = useAuth();
  const [busy, setBusy] = useState("");
  const [note, setNote] = useState(null);
  const [asking, setAsking] = useState(false);
  const choices = exportChoices(scan, can);
  const canSend = Boolean(scan?.id) && can("report:export");
  if (choices.length === 0 && !canSend) return null;

  const start = async (choice) => {
    setBusy(choice.label);
    setNote(null);
    setNote(await runExport(choice, scan));
    setBusy("");
  };

  return (
    <div className="flex flex-col items-end gap-2" data-testid="export-menu">
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button type="button" variant="outline" disabled={Boolean(busy)} data-testid="export-menu-button">
            <Download className="mr-2 h-4 w-4" />
            {busy ? `Preparing ${busy}` : "Export"}
            <ChevronDown className="ml-2 h-4 w-4" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-72">
          {choices.length > 0 && <DropdownMenuLabel>Download</DropdownMenuLabel>}
          {choices.map((choice) => (
            <DropdownMenuItem key={choice.id} onSelect={() => start(choice)} className="flex-col items-start gap-0" data-testid={`export-${choice.id}`}>
              <span>{choice.label}</span>
              <span className="text-xs text-muted-foreground">{choice.hint}</span>
            </DropdownMenuItem>
          ))}
          {canSend && (
            <>
              {choices.length > 0 && <DropdownMenuSeparator />}
              <DropdownMenuItem onSelect={() => setAsking(true)} data-testid="export-defectdojo">
                <Send className="mr-2 h-4 w-4" />
                Send to DefectDojo
              </DropdownMenuItem>
            </>
          )}
        </DropdownMenuContent>
      </DropdownMenu>
      {note && (
        <p role={note.ok ? "status" : "alert"} className={`max-w-sm text-right text-sm ${note.ok ? "text-muted-foreground" : "text-destructive"}`} data-testid="export-note">
          {note.text}
        </p>
      )}
      {canSend && (
        <SendToDefectDojo open={asking} scanId={scan.id} onClose={() => setAsking(false)} onSent={(text) => setNote({ ok: true, text })} />
      )}
    </div>
  );
}
