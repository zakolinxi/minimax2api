import { apiRequest } from "@/shared/api/client";

export type AccountStatus = "active" | "cooldown" | "disabled" | "invalid";
/**
 * "mcode" is the MiniMax Code desktop lane: an OAuth bearer pair instead of the
 * web JWT, routed to the Anthropic Messages endpoint. The two kinds never share
 * an account.
 */
export type AccountKind = "token" | "guest" | "mcode";

/**
 * Region picks which MiniMax deployment the account belongs to. The two run
 * separate account databases, so a token from one is rejected by the other.
 */
export type AccountRegion = "cn" | "global";

/**
 * "auto" is a request-level sentinel, never a stored value: it tells the server
 * to infer the region from the token's own claims. It exists because a token
 * with no phone number carries no hint, and guessing wrong sends every request
 * to a host that rejects it.
 */
export type AccountRegionInput = AccountRegion | "auto";

export type AccountQuota = {
  syncedAt: string;
  available: boolean;
  latencyMs: number;
  plan: string;
  note: string;
};

/**
 * Outcome of the last daily check-in attempt. "" means it has never been tried,
 * which is a distinct state from "failed" and worth showing differently.
 *
 * "unpaid" is the one the upstream cannot report itself: the claim endpoint
 * answers success whether or not the points were issued, so it is decided later
 * from the credit grants.
 */
export type AccountSigninStatus = "" | "ok" | "already" | "failed" | "skipped" | "unpaid";

/** One slot of the seven-day check-in cycle. */
export type SigninDay = {
  dayNo: number;
  points: number;
  status: number;
  isToday: boolean;
};

export type AccountSigninPanel = {
  scene: number;
  days: SigninDay[];
};

/**
 * Balance reported by the upstream.
 *
 * `total` is the number routing acts on. The upstream reports it as a string
 * inside op_credit_summary; the backend parses it, so it arrives here as a
 * number. `free` and `purchased` split that total by origin.
 */
export type AccountCredit = {
  total: number;
  free: number;
  purchased: number;
  planName: string;
  planType: number;
  /**
   * Token Plan subscription read from the same membership response. The tier
   * is the label the web client shows; the expiry is the date it ends, and an
   * elapsed date means the account no longer counts as subscribed.
   */
  tokenPlanTier: string;
  tokenPlanExpiresAt: string;
  syncedAt: string;
};

export type AccountDTO = {
  id: string;
  name: string;
  kind: AccountKind;
  region: AccountRegion;
  userId: string;
  identifier: string;
  /**
   * Login credential used by the automatic re-login. `hasPassword` is projected
   * instead of the password itself: the console never receives the secret, so
   * an edit form can only replace it, never show it.
   */
  email: string;
  hasPassword: boolean;
  autoLogin: boolean;
  lastLoginAt: string;
  lastLoginError: string;
  agentID: string;
  deviceID: string;
  uuid: string;
  screenWidth: number;
  screenHeight: number;
  baseURL: string;
  group: string;
  remark: string;
  status: AccountStatus;
  enabled: boolean;
  priority: number;
  maxConcurrent: number;
  inflight: number;
  cooldownUntil: string;
  failCount: number;
  successCount: number;
  lastUsedAt: string;
  lastError: string;
  createdAt: string;
  updatedAt: string;
  tokenMasked: string;
  quota: AccountQuota | null;
  signinAt: string;
  signinStatus: AccountSigninStatus;
  signinStreak: number;
  signinPoints: number;
  signinTotal: number;
  signinError: string;
  signinPanel: AccountSigninPanel | null;
  credit: AccountCredit | null;
  /**
   * Derived by the backend from the last membership sync: a known paid plan.
   * It is the same rule the pool uses for plan-only models such as H3, so the
   * console never claims an account is eligible when routing disagrees.
   */
  subscribed: boolean;
  /**
   * MiniMax Code accounts only: whether a refresh token is stored (never the
   * token itself) and when the access token expires. The gateway renews it ten
   * minutes before that instant.
   */
  hasRefreshToken?: boolean;
  tokenExpiresAt?: string;
};

export type AccountSummary = {
  total: number;
  active: number;
  cooldown: number;
  disabled: number;
  invalid: number;
  routable: number;
  /**
   * Sum of every account's last observed balance, across the whole pool rather
   * than the current page — the number is about the pool, so paging must not
   * move it.
   */
  creditTotal: number;
  /**
   * How many accounts that sum covers. Accounts whose balance has never been
   * read carry no credit at all, so without this a total of 0 cannot be told
   * apart from a pool that has simply never been polled.
   */
  creditSynced: number;
};

export type AccountListResult = {
  items: AccountDTO[];
  total: number;
  page: number;
  pageSize: number;
  summary: AccountSummary;
};

export type AccountQuery = {
  page: number;
  pageSize: number;
  search?: string;
  status?: string;
  kind?: string;
  group?: string;
  /** "true" / "false"; omitted means no filter. */
  subscribed?: string;
  sortBy?: string;
  sortOrder?: "asc" | "desc";
};

/** Fields the console may write. The backend derives whatever is omitted. */
export type AccountInput = {
  name?: string;
  token?: string;
  region?: AccountRegionInput;
  /** Login credential for the automatic re-login; omitted password keeps it. */
  email?: string;
  password?: string;
  autoLogin?: boolean;
  userId?: string;
  agentID?: string;
  deviceID?: string;
  uuid?: string;
  screenWidth?: number;
  screenHeight?: number;
  baseURL?: string;
  group?: string;
  remark?: string;
  priority?: number;
  maxConcurrent?: number;
  enabled?: boolean;
};

export function listAccounts(query: AccountQuery): Promise<AccountListResult> {
  const params = new URLSearchParams();
  params.set("page", String(query.page));
  params.set("pageSize", String(query.pageSize));
  if (query.search) params.set("search", query.search);
  if (query.status) params.set("status", query.status);
  if (query.kind) params.set("kind", query.kind);
  if (query.group) params.set("group", query.group);
  if (query.subscribed) params.set("subscribed", query.subscribed);
  if (query.sortBy) params.set("sortBy", query.sortBy);
  if (query.sortOrder) params.set("sortOrder", query.sortOrder);
  return apiRequest<AccountListResult>(`/admin/api/accounts?${params.toString()}`);
}

export function createAccount(payload: AccountInput): Promise<{ account: AccountDTO; quotaWarning?: string }> {
  return apiRequest("/admin/api/accounts", { method: "POST", body: payload });
}

export function updateAccount(id: string, payload: AccountInput): Promise<{ account: AccountDTO }> {
  return apiRequest(`/admin/api/accounts/${id}`, { method: "PATCH", body: payload });
}

export function deleteAccount(id: string): Promise<void> {
  return apiRequest(`/admin/api/accounts/${id}`, { method: "DELETE" });
}

export type BatchAction =
  | { action: "enable" | "disable" | "delete" | "clearCooldown" | "quota"; ids: string[] }
  | { action: "concurrency"; ids: string[]; maxConcurrent: number };

export function batchAccounts(payload: BatchAction): Promise<{
  updated?: number;
  deleted?: number;
  succeeded?: number;
  failed?: number;
}> {
  return apiRequest("/admin/api/accounts/batch", { method: "POST", body: payload });
}

/**
 * Bulk import. `tokens` takes one account per line in any of the shapes the
 * backend accepts, and `region` is the fallback for lines that do not name one.
 */
export function importAccounts(payload: {
  tokens?: string;
  region?: AccountRegionInput;
  json?: unknown;
}): Promise<{ created: number; updated: number; failed: number; errors?: string[] }> {
  return apiRequest("/admin/api/accounts/import", { method: "POST", body: payload });
}

export function exportAccounts(limit = 10000): Promise<{ accounts: unknown[]; count: number }> {
  return apiRequest(`/admin/api/accounts/export?limit=${limit}`);
}

export function probeAccount(id: string): Promise<{ ok: boolean; latencyMs: number; message: string; account: AccountDTO }> {
  return apiRequest(`/admin/api/accounts/${id}/probe`, { method: "POST" });
}

export function probeAllAccounts(): Promise<{ healthy: number; unhealthy: number }> {
  return apiRequest("/admin/api/accounts/probe-all", { method: "POST" });
}

export function refreshQuota(id: string): Promise<{ account: AccountDTO }> {
  return apiRequest(`/admin/api/accounts/${id}/quota`, { method: "POST" });
}

export function refreshAllQuota(): Promise<{ succeeded: number; failed: number }> {
  return apiRequest("/admin/api/accounts/quota-all", { method: "POST" });
}

export function cleanupAccounts(statuses: string[]): Promise<{ deleted: number }> {
  return apiRequest("/admin/api/accounts/cleanup", { method: "POST", body: { statuses } });
}

export function listAccountGroups(): Promise<{ groups: string[] }> {
  return apiRequest("/admin/api/accounts/groups");
}

// ------------------------------------------------------------------- sign-in

export type SigninAccountResult = {
  id: string;
  name: string;
  status: AccountSigninStatus;
  points: number;
  streak: number;
  credit: number;
  error: string;
};

export type SigninReport = {
  startedAt: string;
  endedAt: string;
  total: number;
  claimed: number;
  already: number;
  failed: number;
  skipped: number;
  points: number;
  results: SigninAccountResult[];
};

export type SigninOverview = {
  enabled: boolean;
  running: boolean;
  nextRunAt: string;
  lastRunAt: string;
  lastReport: SigninReport | null;
  /** Whether a zero balance is actually holding accounts out of rotation. */
  skipZeroCredit: boolean;
  summary: {
    total: number;
    done: number;
    failed: number;
    skipped: number;
    exhausted: number;
    totalPoints: number;
  };
};

export function getSigninOverview(): Promise<SigninOverview> {
  return apiRequest("/admin/api/signin");
}

/**
 * Triggers a sweep now. Rejects with a 409 when one is already in flight, which
 * the caller should surface as "please wait" rather than as a failure.
 */
export function runSignin(): Promise<{ report: SigninReport; nextRunAt: string }> {
  return apiRequest("/admin/api/signin/run", { method: "POST" });
}

export function signinAccount(id: string): Promise<{ result: SigninAccountResult; account: AccountDTO }> {
  return apiRequest(`/admin/api/accounts/${id}/signin`, { method: "POST" });
}

export function refreshCredit(id: string): Promise<{ credit: AccountCredit; account: AccountDTO }> {
  return apiRequest(`/admin/api/accounts/${id}/credit`, { method: "POST" });
}

/**
 * Signs the account in again through the local browser login bridge, using the
 * stored email/password, and returns the refreshed account.
 */
export function reloginAccount(id: string): Promise<{ account: AccountDTO }> {
  return apiRequest(`/admin/api/accounts/${id}/relogin`, { method: "POST" });
}

// ------------------------------------------------------------ browser sign-in

/**
 * Outcome of a poll. The backend drives the browser itself, so once the status
 * is "ok" the account already exists in the pool and `account` is the same view
 * the list renders — there is nothing left for the console to submit.
 */
export type BrowserLoginResult = {
  status: "pending" | "ok" | "timeout" | "error";
  account?: AccountDTO;
  error?: string;
};

/**
 * Which web site the managed browser opens. Both sign in through the same
 * account OAuth client and yield the same `_token`; only the entry page differs.
 */
export type BrowserLoginSite = "agent" | "code";

/**
 * Opens an upstream sign-in page in a managed browser and returns a session id
 * to poll. The window outlives this request, so the id is the only handle on it.
 *
 * `proxy` is an optional outbound proxy for the browser (e.g. the international
 * site is geo-fenced), forwarded verbatim to the local CDP bridge. Omitted or
 * blank means a direct connection. `site` defaults to the Agent web app; `code`
 * opens code.minimax.io / code.minimax.cn instead. The response echoes both
 * selectors back for redisplay.
 */
export function browserLoginStart(
  region: AccountRegion,
  proxy?: string,
  site: BrowserLoginSite = "agent",
): Promise<{ sessionId: string; target: string; region: string; site: BrowserLoginSite; proxy?: string }> {
  return apiRequest("/admin/api/browser-login", {
    method: "POST",
    body: { region, site, ...(proxy ? { proxy } : {}) },
  });
}

export function browserLoginPoll(sessionId: string): Promise<BrowserLoginResult> {
  return apiRequest(`/admin/api/browser-login/${encodeURIComponent(sessionId)}`);
}

export function browserLoginCancel(sessionId: string): Promise<{ cancelled: boolean }> {
  return apiRequest(`/admin/api/browser-login/${encodeURIComponent(sessionId)}`, { method: "DELETE" });
}

// ------------------------------------------------------------- MiniMax Code
//
// A second account lane: the desktop product's OAuth pair instead of the web
// JWT. Three ways in — device authorization, a pasted pair, or the credential
// files a local installation already has.

/** One device authorization. Secrets (device code, verifier) never leave the server. */
export type MCodeDeviceView = {
  id: string;
  region: AccountRegion;
  status: "pending" | "authorized" | "denied" | "expired" | "failed" | "cancelled";
  error?: string;
  userCode?: string;
  verificationUri?: string;
  verificationUriComplete?: string;
  expiresIn?: number;
  interval?: number;
  /** Present once the authorization succeeded and the account was written. */
  account?: AccountDTO;
};

export function mcodeDeviceStart(region: AccountRegion): Promise<MCodeDeviceView> {
  return apiRequest("/admin/api/accounts/mcode/device", { method: "POST", body: { region } });
}

export function mcodeDevicePoll(id: string): Promise<MCodeDeviceView> {
  return apiRequest(`/admin/api/accounts/mcode/device/${encodeURIComponent(id)}`);
}

export function mcodeDeviceCancel(id: string): Promise<{ status: string }> {
  return apiRequest(`/admin/api/accounts/mcode/device/${encodeURIComponent(id)}`, { method: "DELETE" });
}

/**
 * Validates a pasted pair and adds it. `refresh` is opt-in because a successful
 * refresh rotates the pair and signs the desktop app that owns it out.
 */
export function importMCodeToken(payload: {
  accessToken?: string;
  refreshToken?: string;
  region?: AccountRegion;
  name?: string;
  remark?: string;
  refresh?: boolean;
}): Promise<AccountDTO> {
  return apiRequest("/admin/api/accounts/mcode/token", { method: "POST", body: payload });
}

export type MCodeLocalResult = {
  path: string;
  status: "added" | "skipped" | "failed";
  accountId?: string;
  error?: string;
};

/** Reads an installation's auth directory. Blank path means ~/.minimax/auth. */
export function importLocalMCode(payload: { path?: string; refresh?: boolean }): Promise<{
  root: string;
  results: MCodeLocalResult[];
}> {
  return apiRequest("/admin/api/accounts/mcode/import-local", { method: "POST", body: payload });
}

/** Renews one account now, rather than waiting for the gateway's own sweep. */
export function refreshMCodeAccount(id: string): Promise<AccountDTO> {
  return apiRequest(`/admin/api/accounts/${id}/mcode-refresh`, { method: "POST" });
}

/** One entry of the upstream catalog, as `/mavis/api/v1/models` reports it. */
export type MCodeCatalogModel = {
  id: string;
  name: string;
  reasoning?: boolean;
  attachment?: boolean;
  toolCall?: boolean;
  contextLimit?: number;
  maxOutput?: number;
  input?: string[];
  thinking?: string;
  contextWindows?: number[];
};

/** Reads the live catalog with an existing account's token. */
export function fetchMCodeCatalog(): Promise<{
  accountId: string;
  region: AccountRegion;
  models: MCodeCatalogModel[];
}> {
  return apiRequest("/admin/api/accounts/mcode/catalog");
}
