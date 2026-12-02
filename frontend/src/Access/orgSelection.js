/**
 * The organization a super admin works in (v9.3), kept in this browser.
 *
 * The API reads it from the X-Org header (api.js adds it to every request);
 * empty means "All organizations". Only super admins can switch — for anyone
 * else the server ignores the header, and the switcher is not shown.
 */
export const ORG_KEY = "gl-org";

export function currentOrg() {
  try {
    return window.localStorage.getItem(ORG_KEY) || "";
  } catch {
    return "";
  }
}

export function setCurrentOrg(value) {
  try {
    if (value) window.localStorage.setItem(ORG_KEY, String(value));
    else window.localStorage.removeItem(ORG_KEY);
  } catch {
    /* private mode: the choice lasts for this page only */
  }
}

/** True for the API's answer to an organization that no longer exists. */
export function isUnknownOrgError(error) {
  const d = error?.response?.data?.detail;
  return error?.response?.status === 400 && typeof d === "string" && d.startsWith("Unknown organization");
}
