import { act } from "react";
import { createRoot } from "react-dom/client";
import Help from "./index";

jest.mock("react-router-dom", () => ({ Link: ({ children, to }) => <a href={to}>{children}</a> }), { virtual: true });

global.IS_REACT_ACT_ENVIRONMENT = true;

describe("Help", () => {
  let container;
  let root;
  beforeEach(async () => {
    container = document.createElement("div");
    document.body.appendChild(container);
    root = createRoot(container);
    await act(async () => root.render(<Help />));
  });
  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
  });
  const search = (value) => act(async () => {
    const input = container.querySelector("#scanner-search");
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
  });

  it("should link to sections that exist", () => {
    const targets = [...container.querySelectorAll("nav a")].map((a) => a.getAttribute("href").slice(1));
    expect(targets).toEqual([...container.querySelectorAll("section")].map((s) => s.id));
  });

  it("should filter scanners by what they find", async () => {
    await search("golang");
    expect(container.textContent).toContain("No scanner matches");
    await search("Insecure Go code");
    expect(container.querySelector('[role="status"]').textContent).toBe("Scanners shown: 1");
    expect(container.querySelector("#scanners").textContent).toContain("Gosec");
  });
});
