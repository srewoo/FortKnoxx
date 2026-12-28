import FindingsTab from "./FindingsTab";
import PackagesTab from "./image/PackagesTab";
import LeftOutTab from "./hidden/LeftOutTab";
import LiveRunTab from "./live/LiveRunTab";
import { scanKind } from "@/lib/scanType";

/**
 * The views of one scan. A new view adds its file and one entry here:
 *   { id, label, Component, applies?: (scan) => boolean }
 * `Component` receives `{ detail, scan, scanId }`. The first entry that applies is the default;
 * the open one is kept in the address as `?tab=<id>`.
 */
export const SCAN_TABS = [
  { id: "packages", label: "Packages", Component: PackagesTab, applies: (scan) => scanKind(scan) === "image" },
  { id: "findings", label: "Findings", Component: FindingsTab },
  { id: "left-out", label: "Left out", Component: LeftOutTab },
  { id: "run", label: "Run", Component: LiveRunTab, applies: (scan) => ["live", "agent"].includes(scanKind(scan)) },
];

export const tabsFor = (scan, tabs = SCAN_TABS) => tabs.filter((tab) => !tab.applies || tab.applies(scan));

/** The requested tab if this scan has it, otherwise the first one. */
export const pickTab = (tabs, wanted) => tabs.find((tab) => tab.id === wanted) ?? tabs[0];
