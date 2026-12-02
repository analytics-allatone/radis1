/**
 * useMe — the signed-in user's profile from GET /me, fetched once per page
 * load and shared by the header, the sidebar's user card and the time-zone
 * preference. `refreshMe()` re-reads it after a profile change.
 */
import { useEffect, useSyncExternalStore } from "react";

import api from "../api/api";
import { setTimeZone } from "../utils/timezone";

let me = null;
let inflight = null;
const listeners = new Set();

function emit() {
  listeners.forEach((fn) => fn());
}

export function setMe(next) {
  me = next;
  if (next && next.timezone) setTimeZone(next.timezone);
  emit();
}

export function refreshMe() {
  inflight = Promise.resolve()
    .then(() => api.get("/me", { skipGlobalLoader: true }))
    .then((r) => {
      setMe(r?.data?.data || null);
      return me;
    })
    .catch(() => {
      inflight = null; // let the next mount try again
      return null;
    });
  return inflight;
}

export function loadMe() {
  return inflight || refreshMe();
}

/** For tests. */
export function resetMe() {
  me = null;
  inflight = null;
  emit();
}

const subscribe = (fn) => {
  listeners.add(fn);
  return () => listeners.delete(fn);
};
const snapshot = () => me;

export default function useMe(enabled = true) {
  useEffect(() => {
    if (enabled) loadMe();
  }, [enabled]);
  return useSyncExternalStore(subscribe, snapshot, snapshot);
}

const ROLE_LABELS = { super_admin: "Super Admin", admin: "Admin", view_only: "View only", viewer: "Viewer" };
export function roleLabel(role) {
  if (!role) return "";
  return ROLE_LABELS[role] || role.replace(/_/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}
