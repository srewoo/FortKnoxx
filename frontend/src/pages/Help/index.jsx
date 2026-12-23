import { useEffect } from "react";
import LiveTesting from "./LiveSection";
import { Ai, Pipelines, Privacy, Scanners, Troubleshooting } from "./SetupSections";
import { FirstScan, Results } from "./UsingSections";

const CONTENTS = [
  ["first-scan", "Run your first scan"],
  ["results", "Read the results"],
  ["live-testing", "Test a running application"],
  ["scanners", "Scanners"],
  ["ai", "AI features"],
  ["privacy", "What leaves your server"],
  ["ci", "Use it in a pipeline"],
  ["troubleshooting", "Troubleshooting"],
];

export default function Help() {
  // The page renders after sign-in, too late for the browser's own jump to #section.
  useEffect(() => {
    const id = window.location.hash.slice(1);
    if (id) document.getElementById(id)?.scrollIntoView();
  }, []);

  return (
    <div className="mx-auto max-w-5xl">
      <h1 className="text-4xl font-bold" data-testid="help-title">Help</h1>
      <p className="mt-2 text-muted-foreground">How to scan a repository, read the results and set things up.</p>

      <div className="mt-10 gap-12 lg:grid lg:grid-cols-[12rem_minmax(0,1fr)]">
        <nav aria-label="On this page" className="mb-10 lg:mb-0">
          <ul className="space-y-1 border-l text-sm lg:sticky lg:top-32">
            {CONTENTS.map(([id, title]) => (
              <li key={id}>
                <a href={`#${id}`} className="block py-1.5 pl-4 text-muted-foreground hover:text-foreground">{title}</a>
              </li>
            ))}
          </ul>
        </nav>
        <div>
          <FirstScan />
          <Results />
          <LiveTesting />
          <Scanners />
          <Ai />
          <Privacy />
          <Pipelines />
          <Troubleshooting />
        </div>
      </div>
    </div>
  );
}
