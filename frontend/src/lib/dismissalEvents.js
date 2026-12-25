const EVENT = "fortknoxx:dismissals-changed";

/** Tell every open view that a dismissal was asked for, decided or withdrawn. */
export function announceDismissalChange() {
  window.dispatchEvent(new Event(EVENT));
}

/** Calls `listener` on each change; returns the function that stops listening. */
export function onDismissalChange(listener) {
  window.addEventListener(EVENT, listener);
  return () => window.removeEventListener(EVENT, listener);
}
