/**
 * A tiny in-memory history, one per desktop window.
 *
 * Every app window has its own address (pathname + query + hash) that the page
 * inside reads and writes through the normal router hooks — useNavigate,
 * useSearchParams, useUrlFilters, <Link>. The browser's address bar stays on
 * /app/desktop, so this keeps the entries instead. It exposes the same
 * surface react-router's navigator needs (createHref / push / replace / go /
 * listen) plus `index`, which is how the window bar knows whether Back has
 * anywhere to go.
 */
import { createPath, parsePath } from "react-router-dom";

let keyCounter = 0;
const nextKey = () => `w${(keyCounter += 1).toString(36)}`;

function toLocation(to, state = null, key = nextKey()) {
  const path = typeof to === "string" ? parsePath(to) : to;
  return {
    pathname: path.pathname || "/",
    search: path.search || "",
    hash: path.hash || "",
    state,
    key,
  };
}

export default function createMemoryHistory({ initialEntries = ["/"], initialIndex } = {}) {
  const entries = initialEntries.map((e) => toLocation(e));
  let index = Math.min(Math.max(initialIndex ?? entries.length - 1, 0), entries.length - 1);
  let action = "POP";
  const listeners = new Set();

  const notify = () => listeners.forEach((fn) => fn({ action, location: entries[index] }));

  const history = {
    get index() { return index; },
    get action() { return action; },
    get location() { return entries[index]; },
    get length() { return entries.length; },
    createHref: (to) => (typeof to === "string" ? to : createPath(to)),
    encodeLocation: (to) => toLocation(to, null, "enc"),
    push(to, state) {
      action = "PUSH";
      entries.splice(index + 1, entries.length - index - 1, toLocation(to, state));
      index += 1;
      notify();
    },
    replace(to, state) {
      action = "REPLACE";
      entries[index] = toLocation(to, state);
      notify();
    },
    go(delta) {
      const next = Math.min(Math.max(index + delta, 0), entries.length - 1);
      if (next === index) return;
      action = "POP";
      index = next;
      notify();
    },
    listen(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
  };
  return history;
}
