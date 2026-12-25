import { act } from "react";
import { createRoot } from "react-dom/client";
import { AuthContext } from "@/lib/auth";

// Shared by tests that need a real DOM. Mock axios in the test file itself with
// plain functions: CRA sets resetMocks, which wipes jest.fn implementations.
globalThis.IS_REACT_ACT_ENVIRONMENT = true;

/** Lets pending promises and timers of 0 ms settle. */
export async function flush(rounds = 5) {
  for (let i = 0; i < rounds; i += 1) {
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  }
}

/** Renders `element` for a caller holding `permissions`. Call `unmount()` in afterEach. */
export async function mount(element, { permissions = [] } = {}) {
  const container = document.createElement("div");
  document.body.appendChild(container);
  const root = createRoot(container);
  const wrap = (node) => <AuthContext.Provider value={{ permissions }}>{node}</AuthContext.Provider>;
  await act(async () => root.render(wrap(element)));
  await flush(2);
  const byTestId = (id) => container.querySelector(`[data-testid="${id}"]`);
  const button = (name) => [...container.querySelectorAll("button")].find((b) => b.textContent.trim() === name);
  return {
    container,
    byTestId,
    button,
    text: () => container.textContent,
    click: async (target) => {
      const node = typeof target === "string" ? button(target) : target;
      if (!node) throw new Error(`No button "${target}"`);
      await act(async () => node.click());
      await flush(2);
    },
    type: async (input, value) => {
      await act(async () => {
        const proto = input instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
        Object.getOwnPropertyDescriptor(proto, "value").set.call(input, value);
        input.dispatchEvent(new Event("input", { bubbles: true }));
      });
    },
    rerender: (node) => act(async () => root.render(wrap(node))),
    unmount: async () => {
      await act(async () => root.unmount());
      container.remove();
    },
  };
}
