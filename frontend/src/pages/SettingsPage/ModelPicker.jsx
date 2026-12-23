import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Command, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover";
import { Check, ChevronsUpDown } from "lucide-react";

const MAX_SHOWN = 100; // some APIs list thousands of models

// Searchable list of models. A name that isn't listed can be typed and used too.
export default function ModelPicker({ disabled, id, models, onChoose, value }) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const typed = query.trim();
  const matches = models.filter((model) => model.toLowerCase().includes(typed.toLowerCase()));

  const choose = (model) => {
    setOpen(false);
    setQuery("");
    onChoose(model);
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          id={id}
          type="button"
          variant="outline"
          role="combobox"
          aria-expanded={open}
          disabled={disabled}
          className="w-full justify-between font-normal"
          data-testid="custom-llm-model"
        >
          <span className={value ? "truncate font-mono" : "truncate text-muted-foreground"}>
            {value || "Choose a model"}
          </span>
          <ChevronsUpDown className="h-4 w-4 shrink-0 opacity-50" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-[var(--radix-popover-trigger-width)] p-0" align="start">
        <Command shouldFilter={false}>
          <CommandInput placeholder="Search, or type a model name" value={query} onValueChange={setQuery} />
          <CommandList>
            <CommandGroup>
              {matches.slice(0, MAX_SHOWN).map((model) => (
                <CommandItem key={model} value={model} onSelect={() => choose(model)} className="font-mono">
                  <Check className={`h-4 w-4 shrink-0 ${model === value ? "" : "invisible"}`} />
                  <span className="break-all">{model}</span>
                </CommandItem>
              ))}
              {matches.length > MAX_SHOWN && (
                <p className="px-2 py-3 text-sm text-muted-foreground">
                  {matches.length - MAX_SHOWN} more. Type to narrow the list.
                </p>
              )}
              {typed && !models.includes(typed) && (
                <CommandItem value={`use:${typed}`} onSelect={() => choose(typed)}>
                  <span>Use “<span className="font-mono break-all">{typed}</span>”</span>
                </CommandItem>
              )}
              {!typed && matches.length === 0 && (
                <p className="px-2 py-3 text-sm text-muted-foreground">No models listed. Type a model name.</p>
              )}
            </CommandGroup>
          </CommandList>
        </Command>
      </PopoverContent>
    </Popover>
  );
}
