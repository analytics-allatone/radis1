import api from "../api/api";

/* v9.17.0 - SaaS mode. The onboarding token (between "password chosen" and "RADIS created") lives in sessionStorage:
   it is for the trial set-up pages only and ends with the browser tab. */
const KEY = "radis_onboarding";
const Q = { skipGlobalLoader: true };
const PUB = { skipGlobalLoader: true, skipAuthToken: true };   // sign-up pages: never send a console token

export const getOnboardingToken = () => { try { return sessionStorage.getItem(KEY) || ""; } catch (e) { return ""; } };
export const setOnboardingToken = (t) => { try { if (t) sessionStorage.setItem(KEY, t); else sessionStorage.removeItem(KEY); } catch (e) { /* private window */ } };
const auth = () => ({ ...Q, headers: { Authorization: `Bearer ${getOnboardingToken()}` } });

export const errText = (e, fallback = "Something went wrong. Please try again.") => {
  const d = e?.response?.data?.detail;
  if (typeof d === "string") return d;
  if (Array.isArray(d) && d[0]?.msg) return d.map((x) => x.msg).join("; ");
  return e?.message || fallback;
};
const data = (r) => r?.data?.data;
const full = (r) => ({ data: r?.data?.data, message: r?.data?.message });

let infoP = null;
export const saasInfo = () => {
  // an older server (or a test double) without the endpoint means: an on-premises RADIS
  infoP = infoP || Promise.resolve().then(() => api.get("/saas/info", PUB)).then((r) => data(r) || { mode: "onprem" })
    .catch(() => { infoP = null; return { mode: "onprem" }; });
  return infoP;
};
export const resetSaasInfo = () => { infoP = null; };

export const signUp = (body) => api.post("/saas/signup", body, PUB).then(full);
export const verifyEmail = (token) => api.post("/saas/verify", { token }, PUB).then(data);
export const choosePassword = (token, password) => api.post("/saas/password", { token, password }, PUB).then(data);
export const onboardingLogin = (email, password) => api.post("/saas/login", { email, password }, PUB).then(data);
export const onboarding = () => api.get("/saas/onboarding", auth()).then(data);
export const savePayment = (body) => api.post("/saas/onboarding/payment", body, auth()).then(full);
export const acceptAgreement = (body) => api.post("/saas/onboarding/agreement", body, auth()).then(full);

export const trial = () => api.get("/saas/trial", Q).then(data);
export const confirmTrial = (body) => api.post("/saas/trial/confirm", body, Q).then(full);

export const accounts = () => api.get("/saas/admin/accounts", Q).then(data);
export const account = (id) => api.get(`/saas/admin/accounts/${id}`, Q).then(data);
export const accountAction = (id, action, body = {}) => api.post(`/saas/admin/accounts/${id}/${action}`, body, Q).then(full);
export const mailAccounts = () => api.get("/saas/admin/mail", Q).then(data);
export const mailTest = (to) => api.post("/saas/admin/mail/test", { to }, Q).then(full);
export const saasSettings = () => api.get("/saas/admin/settings", Q).then(data);
export const saveSaasSettings = (body) => api.put("/saas/admin/settings", body, Q).then(full);

export const inr = (n) => (n === null || n === undefined ? null : `₹${Number(n).toLocaleString("en-IN")}`);
export const day = (t) => (t ? new Date(t).toLocaleDateString("en-IN", { day: "numeric", month: "long", year: "numeric" }) : "");
export const dayTime = (t) => (t ? new Date(t).toLocaleString("en-IN", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" }) : "");
