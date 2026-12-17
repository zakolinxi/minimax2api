import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity,
  CalendarCheck,
  ChevronDown,
  Coins,
  Download,
  FileUp,
  Globe,
  KeyRound,
  Pencil,
  Plus,
  RefreshCw,
  Search,
  ShieldAlert,
  SquareTerminal,
  Trash2,
  TimerOff,
  Zap,
  Power,
  PowerOff,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input, Label, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Table, TableActionCell, TableActionHead, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import {
  batchAccounts,
  browserLoginCancel,
  browserLoginPoll,
  browserLoginStart,
  cleanupAccounts,
  createAccount,
  deleteAccount,
  exportAccounts,
  getSigninOverview,
  importAccounts,
  listAccountGroups,
  listAccounts,
  probeAccount,
  probeAllAccounts,
  refreshAllQuota,
  refreshCredit,
  importLocalMCode,
  importMCodeToken,
  fetchMCodeCatalog,
  mcodeDeviceCancel,
  mcodeDevicePoll,
  mcodeDeviceStart,
  refreshMCodeAccount,
  refreshQuota,
  reloginAccount,
  runSignin,
  signinAccount,
  updateAccount,
  type AccountDTO,
  type AccountInput,
  type AccountRegion,
  type AccountRegionInput,
  type AccountSummary,
  type BrowserLoginSite,
  type MCodeCatalogModel,
  type MCodeDeviceView,
  type MCodeLocalResult,
} from "@/features/accounts/accounts-api";
import { AccountNameCell, AccountPlanCell, AccountRoutingCell, AccountStatusCell } from "@/features/accounts/account-name-cell";
import { AccountQuotaCell } from "@/features/accounts/account-quota";
import { AccountCreditCell, AccountSigninCell } from "@/features/accounts/account-signin";
import { getSettings } from "@/features/settings/settings-api";
import { DataTableShell } from "@/shared/components/data-table-shell";
import { EmptyState } from "@/shared/components/data-state";
import { PageHeader } from "@/shared/components/page-header";
import { Pagination } from "@/shared/components/pagination";
import { SortableTableHead } from "@/shared/components/sortable-table-head";
import { errorMessage } from "@/shared/api/client";
import { cn } from "@/shared/lib/cn";
import { formatDateTime, formatNumber } from "@/shared/lib/format";
import { TableSortProvider, useTableSort } from "@/shared/lib/table-sort";

type EditorState = {
  open: boolean;
  mode: "create" | "edit";
  id?: string;
  name: string;
  token: string;
  region: AccountRegionInput;
  /**
   * The login credential behind the automatic re-login. The password is
   * write-only: the backend never returns it, so `hasPassword` is what the form
   * shows, and leaving the field blank keeps the stored secret.
   */
  email: string;
  password: string;
  hasPassword: boolean;
  autoLogin: boolean;
  group: string;
  remark: string;
  priority: number;
  maxConcurrent: number;
  enabled: boolean;
  /**
   * The browser fingerprint. Left blank, the backend generates a self-consistent
   * one, which is what most accounts want — the values only need to match what
   * the signature was computed over. They are exposed because an operator
   * replaying a captured session may want to send the original values.
   */
  advanced: boolean;
  userId: string;
  agentID: string;
  deviceID: string;
  uuid: string;
  screenWidth: number;
  screenHeight: number;
  baseURL: string;
};

const EMPTY_EDITOR: EditorState = {
  open: false,
  mode: "create",
  name: "",
  token: "",
  region: "auto",
  email: "",
  password: "",
  hasPassword: false,
  autoLogin: false,
  group: "",
  remark: "",
  priority: 50,
  maxConcurrent: 2,
  enabled: true,
  advanced: false,
  userId: "",
  agentID: "",
  deviceID: "",
  uuid: "",
  screenWidth: 0,
  screenHeight: 0,
  baseURL: "",
};

/**
 * Projects the advanced fields into an API payload.
 *
 * On create, blanks are omitted so the backend generates a fingerprint. On edit
 * the same blanks mean "leave the stored value alone" for the identity fields —
 * clearing a fingerprint would make the account unroutable — while baseURL is
 * sent verbatim, because removing a relay override is a legitimate edit.
 */
function advancedPayload(state: EditorState): AccountInput {
  const payload: AccountInput = {
    userId: state.userId.trim(),
    agentID: state.agentID.trim(),
    deviceID: state.deviceID.trim(),
    uuid: state.uuid.trim(),
    baseURL: state.baseURL.trim(),
  };
  if (state.screenWidth > 0) payload.screenWidth = state.screenWidth;
  if (state.screenHeight > 0) payload.screenHeight = state.screenHeight;
  return payload;
}

export function AccountsPage() {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [kindFilter, setKindFilter] = useState("");
  const [groupFilter, setGroupFilter] = useState("");
  const [subscriptionFilter, setSubscriptionFilter] = useState("");
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const [editor, setEditor] = useState<EditorState>(EMPTY_EDITOR);
  const [importOpen, setImportOpen] = useState(false);
  const [importText, setImportText] = useState("");
  const [importRegion, setImportRegion] = useState<AccountRegionInput>("auto");
  const [exportOpen, setExportOpen] = useState(false);
  const [exportLimit, setExportLimit] = useState(10000);
  const [exportBusy, setExportBusy] = useState(false);
  const [cleanupOpen, setCleanupOpen] = useState(false);
  const [cleanupStates, setCleanupStates] = useState<string[]>(["invalid"]);
  const [deleteTarget, setDeleteTarget] = useState<AccountDTO | null>(null);
  const [batchDeleteOpen, setBatchDeleteOpen] = useState(false);
  const [concurrencyOpen, setConcurrencyOpen] = useState(false);
  const [concurrencyValue, setConcurrencyValue] = useState(2);

  const [browserOpen, setBrowserOpen] = useState(false);
  const [browserSite, setBrowserSite] = useState<BrowserLoginSite>("agent");
  const [browserRegion, setBrowserRegion] = useState<AccountRegion>("global");
  const [browserProxy, setBrowserProxy] = useState("");
  const [browserBusy, setBrowserBusy] = useState(false);
  // The live session id lives in a ref, not state: the polling loop and the
  // cleanup path both read the current value, and a stale closure here would
  // leave a browser window open.
  const browserSessionRef = useRef<string | null>(null);
  const browserTimerRef = useRef<number | null>(null);
  const browserPollInFlightRef = useRef(false);
  const browserMountedRef = useRef(true);

  // MiniMax Code sign-in. It is a separate dialog because the credential is a
  // different species: an OAuth pair, not a web JWT, and the account it creates
  // lives in another routing lane.
  const [mcodeOpen, setMcodeOpen] = useState(false);
  const [mcodeTab, setMcodeTab] = useState<"device" | "token">("device");
  const [mcodeRegion, setMcodeRegion] = useState<AccountRegion>("global");
  const [mcodeBusy, setMcodeBusy] = useState(false);
  const [mcodeFlow, setMcodeFlow] = useState<MCodeDeviceView | null>(null);
  const [mcodeAccessToken, setMcodeAccessToken] = useState("");
  const [mcodeRefreshToken, setMcodeRefreshToken] = useState("");
  const [mcodeRotate, setMcodeRotate] = useState(false);
  const [mcodeLocalPath, setMcodeLocalPath] = useState("");
  const [mcodeLocalBusy, setMcodeLocalBusy] = useState(false);
  const [mcodeLocalResults, setMcodeLocalResults] = useState<MCodeLocalResult[] | null>(null);
  const [mcodeCatalogBusy, setMcodeCatalogBusy] = useState(false);
  const [mcodeCatalog, setMcodeCatalog] = useState<MCodeCatalogModel[] | null>(null);
  const mcodeFlowRef = useRef<string | null>(null);
  const mcodeTimerRef = useRef<number | null>(null);
  const mcodePollInFlightRef = useRef(false);
  const mcodeMountedRef = useRef(true);

  const accountsQuery = useQuery({
    queryKey: ["accounts", page, pageSize, search, statusFilter, kindFilter, groupFilter, subscriptionFilter],
    queryFn: () =>
      listAccounts({
        page,
        pageSize,
        search: search || undefined,
        status: statusFilter || undefined,
        kind: kindFilter || undefined,
        group: groupFilter || undefined,
        subscribed: subscriptionFilter || undefined,
      }),
    placeholderData: (previous) => previous,
  });

  const groupsQuery = useQuery({ queryKey: ["account-groups"], queryFn: listAccountGroups });

  // Scheduler state, shown in the toolbar so the operator can see when the next
  // automatic sweep lands without opening the settings page.
  const signinQuery = useQuery({
    queryKey: ["signin"],
    queryFn: getSigninOverview,
    refetchInterval: 60_000,
  });
  const signinEnabled = signinQuery.data?.enabled ?? false;
  const skipZeroCredit = signinQuery.data?.skipZeroCredit ?? false;

  // The project-wide outbound proxy (Settings → Upstream → Proxy) is used as the
  // default for the browser-login dialog, so the operator does not retype it on
  // every attempt.
  const settingsQuery = useQuery({ queryKey: ["settings"], queryFn: getSettings, staleTime: 60_000 });
  const projectProxy = settingsQuery.data?.upstream.proxy ?? "";
  // The settings request may resolve after the dialog was opened; fill the field
  // then, but never clobber a value the operator has already typed.
  useEffect(() => {
    if (!browserOpen || !projectProxy) return;
    setBrowserProxy((current) => current || projectProxy);
  }, [browserOpen, projectProxy]);

  // Selection is a shorthand for "the rows I am looking at": once a filter or
  // the search narrows the list, ids picked under the previous view no longer
  // describe what is on screen, and keeping them turns batch actions into
  // accidents against accounts the operator forgot were selected.
  useEffect(() => {
    setSelected(new Set());
  }, [statusFilter, kindFilter, groupFilter, subscriptionFilter, search]);

  // A page can empty out from under the operator (bulk delete, cleanup, another
  // admin sweeping). placeholderData keeps the stale rows visible, so without
  // this the wrong page would never correct itself. Fall back to page 1 once —
  // the guards keep the effect from re-firing on the same settled result.
  useEffect(() => {
    const data = accountsQuery.data;
    if (!data) return;
    const totalPages = Math.max(1, Math.ceil(data.total / pageSize));
    if (data.items.length === 0 && data.total > 0 && page > 1) {
      setPage(1);
    } else if (page > totalPages) {
      setPage(1);
    }
  }, [accountsQuery.data, page, pageSize]);

  const items = accountsQuery.data?.items ?? [];
  const summary: AccountSummary = accountsQuery.data?.summary ?? {
    total: 0,
    active: 0,
    cooldown: 0,
    disabled: 0,
    invalid: 0,
    routable: 0,
    creditTotal: 0,
    creditSynced: 0,
  };
  const total = accountsQuery.data?.total ?? 0;
  const selectedOnPage = items.filter((item) => selected.has(item.id));
  const allPageSelected = items.length > 0 && selectedOnPage.length === items.length;

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["accounts"] });
    void queryClient.invalidateQueries({ queryKey: ["dashboard"] });
  };

  const createMutation = useMutation({
    mutationFn: (state: EditorState) =>
      createAccount({
        name: state.name,
        token: state.token,
        region: state.region,
        autoLogin: state.autoLogin,
        ...(state.email.trim() ? { email: state.email.trim() } : {}),
        ...(state.password ? { password: state.password } : {}),
        group: state.group || undefined,
        remark: state.remark || undefined,
        priority: state.priority,
        maxConcurrent: state.maxConcurrent,
        enabled: state.enabled,
        ...advancedPayload(state),
      }),
    onSuccess: (result) => {
      if (result.quotaWarning) toast.warning(t("accounts.createdWithSyncFailure"));
      else toast.success(t("accounts.created"));
      setEditor(EMPTY_EDITOR);
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const updateMutation = useMutation({
    mutationFn: (state: EditorState) =>
      updateAccount(state.id ?? "", {
        name: state.name,
        // An empty token on edit means "keep the stored one", which is what the
        // backend does when the field is omitted.
        ...(state.token ? { token: state.token } : {}),
        region: state.region,
        autoLogin: state.autoLogin,
        ...(state.email.trim() ? { email: state.email.trim() } : {}),
        ...(state.password ? { password: state.password } : {}),
        group: state.group,
        remark: state.remark,
        priority: state.priority,
        maxConcurrent: state.maxConcurrent,
        enabled: state.enabled,
        ...advancedPayload(state),
      }),
    onSuccess: () => {
      toast.success(t("accounts.updated"));
      setEditor(EMPTY_EDITOR);
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  // Enabling/disabling replays the same fields the edit form submits. The
  // backend treats the identity fields (userId, uuid, baseURL, …) as "clear"
  // when they are missing, so a payload shaped by EMPTY_EDITOR would wipe the
  // custom upstream host and reset the region to auto on every toggle.
  const toggleEnabledMutation = useMutation({
    mutationFn: (account: AccountDTO) =>
      updateAccount(account.id, {
        name: account.name,
        region: account.region,
        group: account.group,
        remark: account.remark,
        priority: account.priority,
        maxConcurrent: account.maxConcurrent,
        enabled: !account.enabled,
        userId: account.userId ?? "",
        agentID: account.agentID ?? "",
        deviceID: account.deviceID ?? "",
        uuid: account.uuid ?? "",
        baseURL: account.baseURL ?? "",
        ...(account.screenWidth > 0 ? { screenWidth: account.screenWidth } : {}),
        ...(account.screenHeight > 0 ? { screenHeight: account.screenHeight } : {}),
      }),
    onSuccess: () => {
      toast.success(t("accounts.updated"));
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const importMutation = useMutation({
    mutationFn: () => importAccounts({ tokens: importText, region: importRegion }),
    onSuccess: (result) => {
      if (result.failed > 0) toast.warning(t("accounts.importedWithFailures", { created: result.created, updated: result.updated, failed: result.failed }));
      else toast.success(t("accounts.imported", { created: result.created, updated: result.updated }));
      setImportText("");
      setImportOpen(false);
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => deleteAccount(id),
    onSuccess: (_result, id) => {
      toast.success(t("accounts.deleted"));
      setDeleteTarget(null);
      // Only the deleted account leaves the selection: a cross-page batch the
      // operator built up must survive one single deletion.
      setSelected((current) => {
        if (!current.has(id)) return current;
        const next = new Set(current);
        next.delete(id);
        return next;
      });
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const batchMutation = useMutation({
    mutationFn: (payload: Parameters<typeof batchAccounts>[0]) => batchAccounts(payload),
    onSuccess: (result, payload) => {
      if (payload.action === "delete") toast.success(t("accounts.batchDeleted", { count: result.deleted ?? 0 }));
      else if (payload.action === "quota") toast.success(t("accounts.allQuotaRefreshed", { succeeded: result.succeeded ?? 0, failed: result.failed ?? 0 }));
      else if (payload.action === "concurrency") toast.success(t("accounts.batchConcurrencyUpdated"));
      else toast.success(t("accounts.batchUpdated"));
      setSelected(new Set());
      setBatchDeleteOpen(false);
      setConcurrencyOpen(false);
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const probeMutation = useMutation({
    mutationFn: (id: string) => probeAccount(id),
    onSuccess: (result) => {
      if (result.ok) toast.success(`${t("accounts.probeSucceeded")} · ${result.latencyMs} ms`);
      else toast.error(`${t("accounts.probeFailed")} · ${result.message}`);
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const quotaMutation = useMutation({
    mutationFn: (id: string) => refreshQuota(id),
    onSuccess: () => {
      toast.success(t("accounts.quotaRefreshed"));
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const probeAllMutation = useMutation({
    mutationFn: () => probeAllAccounts(),
    onSuccess: (result) => {
      toast.success(t("accounts.probeAllDone", { healthy: result.healthy, unhealthy: result.unhealthy }));
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const quotaAllMutation = useMutation({
    mutationFn: () => refreshAllQuota(),
    onSuccess: (result) => {
      toast.success(t("accounts.allQuotaRefreshed", { succeeded: result.succeeded, failed: result.failed }));
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const cleanupMutation = useMutation({
    mutationFn: () => cleanupAccounts(cleanupStates),
    onSuccess: (result) => {
      toast.success(t("accounts.cleanupCompleted", { deleted: result.deleted }));
      setCleanupOpen(false);
      setSelected(new Set());
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const signinOneMutation = useMutation({
    mutationFn: (id: string) => signinAccount(id),
    onSuccess: ({ result }) => {
      // A skip is a complete answer, not a failure: mainland accounts are not
      // covered by the check-in protocol, and reporting that as an error would
      // send the operator hunting for a problem that does not exist.
      if (result.status === "skipped") toast.info(result.error || t("accounts.signinSkipped"));
      else if (result.status === "failed") toast.error(result.error || t("accounts.signinFailed"));
      else if (result.status === "already") toast.success(t("accounts.signinAlreadyToast"));
      else toast.success(t("accounts.signinClaimed", { points: result.points }));
      invalidate();
      void signinQuery.refetch();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const signinAllMutation = useMutation({
    mutationFn: () => runSignin(),
    onSuccess: ({ report }) => {
      toast.success(
        t("accounts.signinAllDone", {
          claimed: report.claimed,
          already: report.already,
          failed: report.failed,
          skipped: report.skipped,
        }),
      );
      invalidate();
      void signinQuery.refetch();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const creditMutation = useMutation({
    mutationFn: (id: string) => refreshCredit(id),
    onSuccess: () => {
      toast.success(t("accounts.creditRefreshed"));
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const reloginMutation = useMutation({
    mutationFn: (id: string) => reloginAccount(id),
    onSuccess: () => {
      toast.success(t("accounts.reloginDone"));
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  // MiniMax Code accounts renew through their own endpoint: there is no browser
  // and no password, only the refresh pair.
  const mcodeRefreshMutation = useMutation({
    mutationFn: (id: string) => refreshMCodeAccount(id),
    onSuccess: () => {
      toast.success(t("accounts.mcodeRefreshed"));
      invalidate();
    },
    onError: (error) => toast.error(errorMessage(error)),
  });

  const busy =
    batchMutation.isPending ||
    probeAllMutation.isPending ||
    quotaAllMutation.isPending ||
    cleanupMutation.isPending ||
    signinAllMutation.isPending;

  const regionOptions = useMemo(
    () => [
      { value: "auto", label: t("accounts.regionAuto") },
      { value: "global", label: t("accounts.regionGlobal") },
      { value: "cn", label: t("accounts.regionCN") },
    ],
    [t],
  );

  // Browser sign-in drives a real upstream page, so "auto" has no meaning here:
  // the window has to be pointed at one of the two sites up front.
  const browserRegionOptions = useMemo(
    () => [
      { value: "global", label: t("accounts.regionGlobal") },
      { value: "cn", label: t("accounts.regionCN") },
    ],
    [t],
  );

  const browserSiteOptions = useMemo(
    () => [
      { value: "agent", label: t("accounts.browserLoginSiteAgent") },
      { value: "code", label: t("accounts.browserLoginSiteCode") },
    ],
    [t],
  );

  const kindOptions = useMemo(
    () => [
      { value: "", label: t("accounts.allTypes") },
      { value: "token", label: "Token" },
      { value: "guest", label: t("accounts.providerMiniMax") + t("accounts.guestSuffix") },
      { value: "mcode", label: t("accounts.kindMCode") },
    ],
    [t],
  );

  const groupOptions = useMemo(
    () => [
      { value: "", label: t("accounts.ungrouped") },
      ...(groupsQuery.data?.groups ?? []).map((group) => ({ value: group, label: group })),
    ],
    [groupsQuery.data, t],
  );

  const subscriptionOptions = useMemo(
    () => [
      { value: "", label: t("accounts.allSubscriptions") },
      { value: "true", label: t("accounts.subscribed") },
      { value: "false", label: t("accounts.unsubscribed") },
    ],
    [t],
  );

  function toggleAccount(id: string, checked: boolean): void {
    setSelected((current) => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  function togglePage(checked: boolean): void {
    setSelected((current) => {
      const next = new Set(current);
      for (const item of items) {
        if (checked) next.add(item.id);
        else next.delete(item.id);
      }
      return next;
    });
  }

  function openEdit(account: AccountDTO): void {
    setEditor({
      open: true,
      mode: "edit",
      id: account.id,
      name: account.name,
      // The token is never sent back to the browser, so editing always starts
      // blank; leaving it blank keeps the stored one.
      token: "",
      region: account.region,
      email: account.email,
      password: "",
      hasPassword: account.hasPassword,
      autoLogin: account.autoLogin,
      group: account.group,
      remark: account.remark,
      priority: account.priority,
      maxConcurrent: account.maxConcurrent,
      enabled: account.enabled,
      advanced: false,
      userId: account.userId,
      agentID: account.agentID,
      deviceID: account.deviceID,
      uuid: account.uuid,
      screenWidth: account.screenWidth,
      screenHeight: account.screenHeight,
      baseURL: account.baseURL,
    });
  }

  async function runExport(): Promise<void> {
    if (exportBusy) return;
    setExportBusy(true);
    try {
      const result = await exportAccounts(exportLimit);
      const blob = new Blob([JSON.stringify(result.accounts, null, 2)], { type: "application/json" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `minimax2api-accounts-${Date.now()}.json`;
      anchor.click();
      URL.revokeObjectURL(url);
      toast.success(t("accounts.exported"));
      setExportOpen(false);
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setExportBusy(false);
    }
  }

  // --------------------------------------------------------- browser sign-in
  //
  // The backend owns the browser window and inserts the account itself once the
  // user signs in, so this side only has to start a session, poll it to a
  // verdict, and refresh the list on success.

  function stopBrowserTimer(): void {
    if (browserTimerRef.current !== null) {
      window.clearInterval(browserTimerRef.current);
      browserTimerRef.current = null;
    }
    browserPollInFlightRef.current = false;
  }

  /**
   * Drops the active session. `cancelSession` tells the backend to close the
   * browser window — skipped on success, because there the backend is already
   * done with it and the account has been written.
   */
  function clearBrowserSession(cancelSession: boolean): void {
    stopBrowserTimer();
    const sessionId = browserSessionRef.current;
    browserSessionRef.current = null;
    setBrowserBusy(false);
    if (cancelSession && sessionId) {
      void browserLoginCancel(sessionId).catch(() => {
        // Best effort: the session may already have reached a verdict.
      });
    }
  }

  function closeBrowserDialog(): void {
    clearBrowserSession(true);
    setBrowserOpen(false);
    setBrowserSite("agent");
    setBrowserRegion("global");
    setBrowserProxy("");
  }

  // Seed the proxy field with the project-wide outbound proxy on open, unless
  // the operator already typed a temporary override.
  function openBrowserDialog(): void {
    const projectProxy = settingsQuery.data?.upstream.proxy ?? "";
    setBrowserProxy((current) => current || projectProxy);
    setBrowserOpen(true);
  }

  function handleBrowserOpenChange(open: boolean): void {
    if (open) {
      openBrowserDialog();
      return;
    }
    // Overlay click, Escape and the close button all land here, and every one
    // of them means the user walked away from a window that is still open.
    closeBrowserDialog();
  }

  function finishBrowserSuccess(): void {
    clearBrowserSession(false);
    setBrowserOpen(false);
    setBrowserSite("agent");
    setBrowserRegion("global");
    setBrowserProxy("");
    toast.success(t("accounts.browserLoginSuccess"));
    invalidate();
  }

  function finishBrowserFailure(message: string): void {
    clearBrowserSession(true);
    // The dialog stays open so the region can be changed and the attempt
    // retried without reopening the menu.
    toast.error(message);
  }

  function startBrowserPolling(sessionId: string): void {
    stopBrowserTimer();
    browserTimerRef.current = window.setInterval(() => {
      // A slow response must not stack up behind the next tick, or a single
      // verdict would be reported several times.
      if (browserPollInFlightRef.current) return;
      browserPollInFlightRef.current = true;
      void browserLoginPoll(sessionId)
        .then((result) => {
          // Ignore anything that lands after the dialog closed or the component
          // unmounted — the session ref is the guard against a stale response.
          if (!browserMountedRef.current || browserSessionRef.current !== sessionId) return;
          if (result.status === "pending") return;
          if (result.status === "ok") finishBrowserSuccess();
          else finishBrowserFailure(result.error || t("accounts.browserLoginFailed"));
        })
        .catch((error: unknown) => {
          if (!browserMountedRef.current || browserSessionRef.current !== sessionId) return;
          finishBrowserFailure(errorMessage(error));
        })
        .finally(() => {
          browserPollInFlightRef.current = false;
        });
    }, 1500);
  }

  async function startBrowserLogin(): Promise<void> {
    setBrowserBusy(true);
    try {
      const result = await browserLoginStart(browserRegion, browserProxy, browserSite);
      if (!browserMountedRef.current) {
        // The page went away between the click and the response; close the
        // window nobody is waiting on.
        void browserLoginCancel(result.sessionId).catch(() => undefined);
        return;
      }
      browserSessionRef.current = result.sessionId;
      startBrowserPolling(result.sessionId);
    } catch (error) {
      if (!browserMountedRef.current) return;
      setBrowserBusy(false);
      toast.error(errorMessage(error));
    }
  }

  useEffect(() => {
    browserMountedRef.current = true;
    return () => {
      browserMountedRef.current = false;
      if (browserTimerRef.current !== null) {
        window.clearInterval(browserTimerRef.current);
        browserTimerRef.current = null;
      }
      const sessionId = browserSessionRef.current;
      browserSessionRef.current = null;
      if (sessionId) {
        void browserLoginCancel(sessionId).catch(() => {
          // Best effort on teardown.
        });
      }
    };
  }, []);

  // -------------------------------------------------------- MiniMax Code sign-in
  //
  // Device authorization is the desktop client's own flow: the console shows a
  // user code, the operator approves it in a browser, and the backend turns the
  // poll result into an account. The two import paths next to it exist for
  // machines that already have a pair.

  function stopMcodeTimer(): void {
    if (mcodeTimerRef.current !== null) {
      window.clearInterval(mcodeTimerRef.current);
      mcodeTimerRef.current = null;
    }
    mcodePollInFlightRef.current = false;
  }

  function clearMcodeFlow(cancelSession: boolean): void {
    stopMcodeTimer();
    const flowId = mcodeFlowRef.current;
    mcodeFlowRef.current = null;
    setMcodeBusy(false);
    if (cancelSession && flowId) {
      void mcodeDeviceCancel(flowId).catch(() => {
        // The flow may already have reached a verdict; cancelling is best effort.
      });
    }
  }

  function handleMcodeOpenChange(open: boolean): void {
    if (open) {
      setMcodeOpen(true);
      return;
    }
    clearMcodeFlow(true);
    setMcodeOpen(false);
    setMcodeFlow(null);
    setMcodeTab("device");
    setMcodeRegion("global");
    setMcodeAccessToken("");
    setMcodeRefreshToken("");
    setMcodeRotate(false);
    setMcodeLocalPath("");
    setMcodeLocalResults(null);
  }

  function finishMcodeSuccess(): void {
    clearMcodeFlow(false);
    setMcodeFlow(null);
    setMcodeOpen(false);
    setMcodeTab("device");
    setMcodeRegion("global");
    setMcodeAccessToken("");
    setMcodeRefreshToken("");
    setMcodeRotate(false);
    setMcodeLocalResults(null);
    toast.success(t("accounts.mcodeSuccess"));
    invalidate();
  }

  function finishMcodeFailure(message: string): void {
    clearMcodeFlow(false);
    setMcodeFlow(null);
    toast.error(message);
  }

  function mcodeFailureText(view: MCodeDeviceView): string {
    if (view.error) return view.error;
    switch (view.status) {
      case "denied":
        return t("accounts.mcodeDenied");
      case "expired":
        return t("accounts.mcodeExpired");
      case "cancelled":
        return t("accounts.mcodeCancelled");
      default:
        return t("accounts.mcodeFailed");
    }
  }

  function startMcodePolling(flowId: string): void {
    stopMcodeTimer();
    mcodeTimerRef.current = window.setInterval(() => {
      if (mcodePollInFlightRef.current) return;
      mcodePollInFlightRef.current = true;
      void mcodeDevicePoll(flowId)
        .then((view) => {
          if (!mcodeMountedRef.current || mcodeFlowRef.current !== flowId) return;
          setMcodeFlow(view);
          if (view.status === "pending") return;
          if (view.status === "authorized") {
            finishMcodeSuccess();
            return;
          }
          finishMcodeFailure(mcodeFailureText(view));
        })
        .catch((error: unknown) => {
          if (!mcodeMountedRef.current || mcodeFlowRef.current !== flowId) return;
          finishMcodeFailure(errorMessage(error));
        })
        .finally(() => {
          mcodePollInFlightRef.current = false;
        });
    }, 2000);
  }

  async function startMcodeDevice(): Promise<void> {
    setMcodeBusy(true);
    setMcodeFlow(null);
    try {
      const view = await mcodeDeviceStart(mcodeRegion);
      if (!mcodeMountedRef.current) {
        void mcodeDeviceCancel(view.id).catch(() => undefined);
        return;
      }
      mcodeFlowRef.current = view.id;
      setMcodeFlow(view);
      setMcodeBusy(false);
      startMcodePolling(view.id);
    } catch (error) {
      if (!mcodeMountedRef.current) return;
      setMcodeBusy(false);
      toast.error(errorMessage(error));
    }
  }

  async function submitMcodeToken(): Promise<void> {
    if (!mcodeAccessToken.trim() && !mcodeRefreshToken.trim()) {
      toast.error(t("accounts.mcodeTokenRequired"));
      return;
    }
    setMcodeBusy(true);
    try {
      await importMCodeToken({
        accessToken: mcodeAccessToken.trim() || undefined,
        refreshToken: mcodeRefreshToken.trim() || undefined,
        region: mcodeRegion,
        refresh: mcodeRotate && Boolean(mcodeRefreshToken.trim()),
      });
      finishMcodeSuccess();
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setMcodeBusy(false);
    }
  }

  async function runMcodeLocalImport(): Promise<void> {
    setMcodeLocalBusy(true);
    setMcodeLocalResults(null);
    try {
      const result = await importLocalMCode({
        path: mcodeLocalPath.trim() || undefined,
        refresh: mcodeRotate,
      });
      setMcodeLocalResults(result.results);
      const added = result.results.filter((item) => item.status === "added").length;
      if (added > 0) {
        invalidate();
        toast.success(t("accounts.mcodeLocalAdded", { count: added }));
      } else {
        toast.error(t("accounts.mcodeLocalNone"));
      }
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setMcodeLocalBusy(false);
    }
  }

  async function loadMcodeCatalog(): Promise<void> {
    setMcodeCatalogBusy(true);
    try {
      const result = await fetchMCodeCatalog();
      setMcodeCatalog(result.models);
      if (result.models.length === 0) {
        toast.error(t("accounts.mcodeCatalogEmpty"));
      }
    } catch (error) {
      toast.error(errorMessage(error));
    } finally {
      setMcodeCatalogBusy(false);
    }
  }

  useEffect(() => {
    mcodeMountedRef.current = true;
    return () => {
      mcodeMountedRef.current = false;
      if (mcodeTimerRef.current !== null) {
        window.clearInterval(mcodeTimerRef.current);
        mcodeTimerRef.current = null;
      }
      const flowId = mcodeFlowRef.current;
      mcodeFlowRef.current = null;
      if (flowId) {
        void mcodeDeviceCancel(flowId).catch(() => {
          // Best effort on teardown.
        });
      }
    };
  }, []);

  return (
    <div className="space-y-5">
      <PageHeader
        title={t("accounts.title")}
        description={t("accounts.description")}
        actions={
          <>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="sm">
                  <Plus />
                  {t("accounts.connectAccount")}
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent className="w-52">
                <DropdownMenuLabel>{t("accounts.connectAccount")}</DropdownMenuLabel>
                <DropdownMenuItem onClick={() => setEditor({ ...EMPTY_EDITOR, open: true })}>
                  <SquareTerminal />
                  {t("accounts.tokenLogin")}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={openBrowserDialog}>
                  <Globe />
                  {t("accounts.browserLogin")}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setMcodeOpen(true)}>
                  <KeyRound />
                  {t("accounts.mcodeLogin")}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => setImportOpen(true)}>
                  <FileUp />
                  {t("accounts.quickImport")}
                </DropdownMenuItem>
                <DropdownMenuSeparator />
                <DropdownMenuItem onClick={() => setExportOpen(true)}>
                  <Download />
                  {t("accounts.exportAuth")}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </>
        }
      />

      <section className="grid grid-cols-2 gap-2 xl:grid-cols-5">
        <AccountMetricPanel
          tone="text-quota-product-1"
          icon={<SquareTerminal />}
          loading={accountsQuery.isPending}
          label={t("accounts.totalAccountCount")}
          value={formatNumber(summary.total)}
          detail={t("accounts.routableAccountCount", { count: formatNumber(summary.routable) })}
        />
        <AccountMetricPanel
          tone="text-quota-product-2"
          icon={<Zap />}
          loading={accountsQuery.isPending}
          label={t("accounts.statusActive")}
          value={formatNumber(summary.active)}
          detail={t("accounts.routableAccountCount", { count: formatNumber(summary.routable) })}
        />
        <AccountMetricPanel
          tone="text-quota-product-4"
          icon={<Coins />}
          loading={accountsQuery.isPending}
          label={t("accounts.creditTotal")}
          value={formatNumber(summary.creditTotal)}
          detail={t("accounts.creditTotalDetail", { count: formatNumber(summary.creditSynced) })}
        />
        <AccountMetricPanel
          tone="text-quota-product-3"
          icon={<TimerOff />}
          loading={accountsQuery.isPending}
          label={t("accounts.statusCooldown")}
          value={formatNumber(summary.cooldown)}
          detail={t("accounts.cooldownWaiting", { count: formatNumber(summary.cooldown) })}
        />
        <AccountMetricPanel
          tone="text-quota-product-6"
          icon={<ShieldAlert />}
          loading={accountsQuery.isPending}
          label={t("accounts.abnormalAccountCount")}
          value={formatNumber(summary.invalid + summary.disabled)}
          detail={t("accounts.abnormalBreakdown", {
            invalid: formatNumber(summary.invalid),
            disabled: formatNumber(summary.disabled),
          })}
        />
      </section>

      <DataTableShell
        toolbar={
          <>
            <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
              <div className="relative min-w-52 flex-1 sm:max-w-64">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                <Input
                  className="h-8 pl-9 text-xs"
                  value={search}
                  onChange={(event) => {
                    setSearch(event.target.value);
                    setPage(1);
                  }}
                  placeholder={t("accounts.search")}
                  aria-label={t("accounts.search")}
                />
              </div>
              <Select
                ariaLabel={t("accounts.statusFilter")}
                className="min-w-28"
                value={statusFilter}
                onChange={(value) => {
                  setStatusFilter(value);
                  setPage(1);
                }}
                options={[
                  { value: "", label: t("accounts.allStatus") },
                  { value: "active", label: t("accounts.statusActive") },
                  { value: "cooldown", label: t("accounts.statusCooldown") },
                  { value: "disabled", label: t("accounts.statusDisabled") },
                  { value: "invalid", label: t("accounts.statusInvalid") },
                ]}
              />
              <Select
                ariaLabel={t("accounts.typeFilter")}
                className="min-w-28"
                value={kindFilter}
                onChange={(value) => {
                  setKindFilter(value);
                  setPage(1);
                }}
                options={kindOptions}
              />
              <Select
                ariaLabel={t("accounts.group")}
                className="min-w-28"
                value={groupFilter}
                onChange={(value) => {
                  setGroupFilter(value);
                  setPage(1);
                }}
                options={groupOptions}
              />
              {/* Plan status is a routing input for the H3 video models, not a
                  cosmetic filter: an account without a paid plan is never
                  picked for them. */}
              <Select
                ariaLabel={t("accounts.subscriptionFilter")}
                className="min-w-28"
                value={subscriptionFilter}
                onChange={(value) => {
                  setSubscriptionFilter(value);
                  setPage(1);
                }}
                options={subscriptionOptions}
              />
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {selected.size > 0 ? (
                <>
                  <Badge variant="secondary" className="h-6">
                    {t("accounts.selectedCount", { count: selected.size })}
                  </Badge>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busy}
                    onClick={() => batchMutation.mutate({ action: "enable", ids: [...selected] })}
                  >
                    <Power />
                    {t("accounts.enableSelected")}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busy}
                    onClick={() => batchMutation.mutate({ action: "disable", ids: [...selected] })}
                  >
                    <PowerOff />
                    {t("accounts.disableSelected")}
                  </Button>
                  <Button variant="secondary" size="sm" disabled={busy} onClick={() => setConcurrencyOpen(true)}>
                    <Activity />
                    {t("accounts.batchSetConcurrency")}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busy}
                    onClick={() => batchMutation.mutate({ action: "clearCooldown", ids: [...selected] })}
                  >
                    <TimerOff />
                    {t("accounts.clearCooldown")}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    disabled={busy}
                    onClick={() => batchMutation.mutate({ action: "quota", ids: [...selected] })}
                  >
                    <RefreshCw />
                    {t("accounts.refreshQuota")}
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="bg-destructive/10 text-destructive hover:bg-destructive/15 hover:text-destructive"
                    disabled={busy}
                    onClick={() => setBatchDeleteOpen(true)}
                  >
                    <Trash2 />
                    {t("common.delete")}
                  </Button>
                </>
              ) : (
                <>
                  <Button variant="secondary" size="sm" disabled={busy} onClick={() => signinAllMutation.mutate()}>
                    <CalendarCheck />
                    {t("accounts.signinAll")}
                  </Button>
                  <Button variant="secondary" size="sm" disabled={busy} onClick={() => quotaAllMutation.mutate()}>
                    <RefreshCw />
                    {t("accounts.refreshQuotaAll")}
                  </Button>
                  <Button variant="secondary" size="sm" disabled={busy} onClick={() => probeAllMutation.mutate()}>
                    <Activity />
                    {t("accounts.probeAll")}
                  </Button>
                  <Button variant="secondary" size="sm" disabled={busy} onClick={() => setCleanupOpen(true)}>
                    <Trash2 />
                    {t("accounts.cleanupAction")}
                  </Button>
                </>
              )}
            </div>
            {signinEnabled && signinQuery.data?.nextRunAt ? (
              <p className="mt-2 text-right text-[10px] text-muted-foreground">
                {t("accounts.signinNextRun", {
                  time: formatDateTime(signinQuery.data.nextRunAt, i18n.language),
                })}
              </p>
            ) : null}
          </>
        }
        footer={
          <Pagination
            page={page}
            pageSize={pageSize}
            total={total}
            onPageChange={setPage}
            onPageSizeChange={(size) => {
              setPageSize(size);
              setPage(1);
            }}
          />
        }
      >
        {accountsQuery.isPending ? (
          <div className="flex h-64 items-center justify-center">
            <Spinner className="size-5" />
          </div>
        ) : items.length === 0 ? (
          <EmptyState label={t("common.empty")} />
        ) : (
          <TableSortProvider initial={{ field: "createdAt", order: "desc" }}>
            <AccountsTable
              items={items}
              selected={selected}
              allPageSelected={allPageSelected}
              onToggleAccount={toggleAccount}
              onTogglePage={togglePage}
              skipZeroCredit={skipZeroCredit}
              onEdit={openEdit}
              onProbe={(id) => probeMutation.mutate(id)}
              onQuota={(id) => quotaMutation.mutate(id)}
              onSignin={(id) => signinOneMutation.mutate(id)}
              onCredit={(id) => creditMutation.mutate(id)}
              onRelogin={(id) => reloginMutation.mutate(id)}
              onMCodeRefresh={(id) => mcodeRefreshMutation.mutate(id)}
              onClearCooldown={(id) => batchMutation.mutate({ action: "clearCooldown", ids: [id] })}
              onToggleEnabled={(account) => toggleEnabledMutation.mutate(account)}
              onDelete={setDeleteTarget}
            />
          </TableSortProvider>
        )}
      </DataTableShell>

      <Dialog open={editor.open} onOpenChange={(open) => setEditor((current) => ({ ...current, open }))}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{editor.mode === "create" ? t("accounts.addTitle") : t("accounts.editTitle")}</DialogTitle>
            <DialogDescription>{t("accounts.addDescription")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="account-name">
                {t("accounts.name")}
                <span className="ml-2 text-[10px] text-muted-foreground">{t("common.optional")}</span>
              </Label>
              <Input
                id="account-name"
                value={editor.name}
                onChange={(event) => setEditor((current) => ({ ...current, name: event.target.value }))}
                placeholder="global-01"
              />
              <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.nameHelp")}</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="account-token">
                {t("accounts.token")}
                {editor.mode === "edit" ? <span className="ml-2 text-[10px] text-muted-foreground">{t("common.keepConfigured")}</span> : null}
              </Label>
              <Textarea
                id="account-token"
                className="min-h-24 font-mono text-[11px]"
                value={editor.token}
                onChange={(event) => setEditor((current) => ({ ...current, token: event.target.value }))}
                placeholder={t("accounts.tokenPlaceholder")}
              />
              <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.tokenHelp")}</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="account-region">{t("accounts.region")}</Label>
              <Select
                ariaLabel={t("accounts.region")}
                value={editor.region}
                onChange={(value) => setEditor((current) => ({ ...current, region: value as AccountRegionInput }))}
                options={regionOptions}
              />
              <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.regionHelp")}</p>
            </div>

            <div className="space-y-3 rounded-md border border-border/60 p-3">
              <div className="flex items-start justify-between gap-3">
                <div>
                  <Label htmlFor="account-auto-login">{t("accounts.autoLogin")}</Label>
                  <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.autoLoginHelp")}</p>
                </div>
                <Checkbox
                  id="account-auto-login"
                  checked={editor.autoLogin}
                  onCheckedChange={(checked) => setEditor((current) => ({ ...current, autoLogin: checked === true }))}
                  aria-label={t("accounts.autoLogin")}
                />
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="space-y-2">
                  <Label htmlFor="account-email">{t("accounts.loginEmail")}</Label>
                  <Input
                    id="account-email"
                    value={editor.email}
                    onChange={(event) => setEditor((current) => ({ ...current, email: event.target.value }))}
                    placeholder="name@example.com"
                    autoComplete="off"
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="account-password">{t("accounts.loginPassword")}</Label>
                  <Input
                    id="account-password"
                    type="password"
                    value={editor.password}
                    onChange={(event) => setEditor((current) => ({ ...current, password: event.target.value }))}
                    placeholder={editor.hasPassword ? t("accounts.passwordStored") : ""}
                    autoComplete="new-password"
                  />
                </div>
              </div>
              <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.loginCredentialHelp")}</p>
            </div>

            <div className="rounded-md border border-border/60">
              <button
                type="button"
                className="flex w-full items-center justify-between px-3 py-2 text-xs text-muted-foreground transition-colors hover:text-foreground"
                onClick={() => setEditor((current) => ({ ...current, advanced: !current.advanced }))}
              >
                <span>{t("accounts.advanced")}</span>
                <ChevronDown className={cn("size-3.5 transition-transform", editor.advanced && "rotate-180")} />
              </button>
              {editor.advanced ? (
                <div className="grid gap-4 border-t border-border/60 p-3 sm:grid-cols-2">
                  <div className="space-y-2">
                    <Label htmlFor="account-user-id">{t("accounts.userId")}</Label>
                    <Input
                      id="account-user-id"
                      className="font-mono text-[11px]"
                      value={editor.userId}
                      onChange={(event) => setEditor((current) => ({ ...current, userId: event.target.value }))}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="account-agent-id">{t("accounts.agentId")}</Label>
                    <Input
                      id="account-agent-id"
                      className="font-mono text-[11px]"
                      value={editor.agentID}
                      onChange={(event) => setEditor((current) => ({ ...current, agentID: event.target.value }))}
                      placeholder={t("accounts.agentIdPlaceholder")}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="account-uuid">{t("accounts.fingerprintUUID")}</Label>
                    <Input
                      id="account-uuid"
                      className="font-mono text-[11px]"
                      value={editor.uuid}
                      onChange={(event) => setEditor((current) => ({ ...current, uuid: event.target.value }))}
                      placeholder={t("accounts.fingerprintPlaceholder")}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="account-device-id">{t("accounts.fingerprintDevice")}</Label>
                    <Input
                      id="account-device-id"
                      className="font-mono text-[11px]"
                      value={editor.deviceID}
                      onChange={(event) => setEditor((current) => ({ ...current, deviceID: event.target.value }))}
                      placeholder={t("accounts.fingerprintPlaceholder")}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="account-screen-width">{t("accounts.screenWidth")}</Label>
                    <Input
                      id="account-screen-width"
                      type="number"
                      value={editor.screenWidth}
                      onChange={(event) => setEditor((current) => ({ ...current, screenWidth: Number(event.target.value) }))}
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="account-screen-height">{t("accounts.screenHeight")}</Label>
                    <Input
                      id="account-screen-height"
                      type="number"
                      value={editor.screenHeight}
                      onChange={(event) => setEditor((current) => ({ ...current, screenHeight: Number(event.target.value) }))}
                    />
                  </div>
                  <div className="space-y-2 sm:col-span-2">
                    <Label htmlFor="account-base-url">{t("accounts.baseURL")}</Label>
                    <Input
                      id="account-base-url"
                      className="font-mono text-[11px]"
                      value={editor.baseURL}
                      onChange={(event) => setEditor((current) => ({ ...current, baseURL: event.target.value }))}
                      placeholder={t("accounts.baseURLPlaceholder")}
                    />
                    <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.baseURLHelp")}</p>
                  </div>
                </div>
              ) : null}
            </div>
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="account-group">{t("accounts.group")}</Label>
                <Input
                  id="account-group"
                  value={editor.group}
                  onChange={(event) => setEditor((current) => ({ ...current, group: event.target.value }))}
                  placeholder={t("accounts.groupPlaceholder")}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="account-priority">{t("accounts.priorityLabel")}</Label>
                <Input
                  id="account-priority"
                  type="number"
                  min={1}
                  max={100}
                  value={editor.priority}
                  onChange={(event) => setEditor((current) => ({ ...current, priority: Number(event.target.value) }))}
                />
                <p className="text-[11px] text-muted-foreground">{t("accounts.priorityHelp")}</p>
              </div>
              <div className="space-y-2">
                <Label htmlFor="account-concurrency">{t("accounts.maxConcurrent")}</Label>
                <Input
                  id="account-concurrency"
                  type="number"
                  min={1}
                  max={256}
                  value={editor.maxConcurrent}
                  onChange={(event) => setEditor((current) => ({ ...current, maxConcurrent: Number(event.target.value) }))}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="account-remark">{t("accounts.remarkLabel")}</Label>
                <Input
                  id="account-remark"
                  value={editor.remark}
                  onChange={(event) => setEditor((current) => ({ ...current, remark: event.target.value }))}
                  placeholder={t("accounts.remarkPlaceholder")}
                />
              </div>
            </div>
          </div>
          <DialogFooter>
            <Button variant="secondary" size="sm" onClick={() => setEditor(EMPTY_EDITOR)}>
              {t("common.cancel")}
            </Button>
            <Button
              size="sm"
              disabled={createMutation.isPending || updateMutation.isPending}
              onClick={() => {
                // The name is deliberately not required. The backend names an
                // account after its identifier when the field is blank, and
                // keeps the existing name on edit — so demanding one here
                // blocked the flow the README describes (paste a token, save)
                // with a toast that says only "此项必填".
                if (editor.mode === "create" && !editor.token.trim()) {
                  toast.error(t("errors.required"));
                  return;
                }
                if (editor.mode === "create") createMutation.mutate(editor);
                else updateMutation.mutate(editor);
              }}
            >
              {t("common.save")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={importOpen} onOpenChange={setImportOpen}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{t("accounts.quickImportTitle")}</DialogTitle>
            <DialogDescription>{t("accounts.quickImportDescription")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="import-region">{t("accounts.region")}</Label>
              <Select
                ariaLabel={t("accounts.region")}
                value={importRegion}
                onChange={(value) => setImportRegion(value as AccountRegionInput)}
                options={regionOptions}
              />
              <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.importRegionHelp")}</p>
            </div>
            <Textarea
              className="min-h-40 font-mono text-[11px]"
              value={importText}
              onChange={(event) => setImportText(event.target.value)}
              placeholder={t("accounts.importPlaceholder")}
            />
            <label className="inline-flex cursor-pointer items-center gap-2 text-xs text-muted-foreground">
              <FileUp className="size-3.5" />
              {t("accounts.uploadTXT")}
              <input
                type="file"
                accept=".txt,.json,text/plain,application/json"
                className="hidden"
                onChange={(event) => {
                  const file = event.target.files?.[0];
                  if (!file) return;
                  void file
                    .text()
                    .then((text) => setImportText((current) => (current ? `${current}\n${text}` : text)))
                    .catch(() => toast.error(t("accounts.importFileReadFailed")));
                  event.target.value = "";
                }}
              />
            </label>
          </div>
          <DialogFooter>
            <Button variant="secondary" size="sm" onClick={() => setImportOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button size="sm" disabled={importMutation.isPending || !importText.trim()} onClick={() => importMutation.mutate()}>
              {t("accounts.importAction")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={mcodeOpen} onOpenChange={handleMcodeOpenChange}>
        <DialogContent className="max-w-xl">
          <DialogHeader>
            <DialogTitle>{t("accounts.mcodeTitle")}</DialogTitle>
            <DialogDescription>{t("accounts.mcodeDescription")}</DialogDescription>
          </DialogHeader>

          <div className="flex gap-2">
            <Button
              size="sm"
              variant={mcodeTab === "device" ? "default" : "secondary"}
              disabled={mcodeBusy}
              onClick={() => setMcodeTab("device")}
            >
              {t("accounts.mcodeTabDevice")}
            </Button>
            <Button
              size="sm"
              variant={mcodeTab === "token" ? "default" : "secondary"}
              disabled={mcodeBusy}
              onClick={() => setMcodeTab("token")}
            >
              {t("accounts.mcodeTabToken")}
            </Button>
          </div>

          <div className="space-y-2">
            <Label>{t("accounts.region")}</Label>
            <Select
              ariaLabel={t("accounts.region")}
              disabled={mcodeBusy}
              value={mcodeRegion}
              onChange={(value) => setMcodeRegion(value as AccountRegion)}
              options={browserRegionOptions}
            />
            <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.mcodeRegionHelp")}</p>
          </div>

          <div className="space-y-2 rounded-md border border-border/60 p-3">
            <div className="flex items-center justify-between gap-2">
              <Label>{t("accounts.mcodeCatalogTitle")}</Label>
              <Button size="sm" variant="secondary" disabled={mcodeCatalogBusy} onClick={() => void loadMcodeCatalog()}>
                {t("accounts.mcodeCatalogAction")}
              </Button>
            </div>
            <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.mcodeCatalogHelp")}</p>
            {mcodeCatalog ? (
              <ul className="space-y-1 text-[11px]">
                {mcodeCatalog.map((item) => (
                  <li key={item.id} className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono">{item.id}</span>
                    <span className="shrink-0 text-muted-foreground">
                      {item.name}
                      {item.contextLimit ? ` · ${formatNumber(item.contextLimit)}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>

          {mcodeTab === "device" ? (
            <div className="space-y-3">
              {mcodeFlow && (mcodeFlow.status === "pending" || !mcodeFlow.status) ? (
                <div className="space-y-2 rounded-md border border-border/60 bg-secondary/30 p-3">
                  <p className="text-xs text-muted-foreground">{t("accounts.mcodeUserCode")}</p>
                  <p className="font-mono text-2xl tracking-[0.2em]">{mcodeFlow.userCode}</p>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      size="sm"
                      variant="secondary"
                      onClick={() => {
                        void navigator.clipboard?.writeText(mcodeFlow.userCode ?? "").then(
                          () => toast.success(t("accounts.mcodeCopied")),
                          () => toast.error(t("accounts.mcodeCopyFailed")),
                        );
                      }}
                    >
                      {t("accounts.mcodeCopyCode")}
                    </Button>
                    <Button
                      size="sm"
                      onClick={() => {
                        const url = mcodeFlow.verificationUriComplete || mcodeFlow.verificationUri;
                        if (url) window.open(url, "_blank", "noopener,noreferrer");
                      }}
                    >
                      <Globe />
                      {t("accounts.mcodeOpenPage")}
                    </Button>
                  </div>
                  <p className="flex items-center gap-2 text-[11px] text-muted-foreground" aria-live="polite">
                    <Spinner className="size-3" />
                    {t("accounts.mcodeWaiting")}
                  </p>
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">{t("accounts.mcodeDeviceHelp")}</p>
              )}
              <Button size="sm" disabled={mcodeBusy} onClick={() => void startMcodeDevice()}>
                {mcodeFlow ? t("accounts.mcodeRestart") : t("accounts.mcodeStart")}
              </Button>
            </div>
          ) : (
            <div className="space-y-3">
              <div className="space-y-2">
                <Label htmlFor="mcode-access-token">{t("accounts.mcodeAccessToken")}</Label>
                <Textarea
                  id="mcode-access-token"
                  className="min-h-16 font-mono text-[11px]"
                  disabled={mcodeBusy}
                  value={mcodeAccessToken}
                  onChange={(event) => setMcodeAccessToken(event.target.value)}
                  placeholder="mmoat_..."
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="mcode-refresh-token">{t("accounts.mcodeRefreshToken")}</Label>
                <Textarea
                  id="mcode-refresh-token"
                  className="min-h-16 font-mono text-[11px]"
                  disabled={mcodeBusy}
                  value={mcodeRefreshToken}
                  onChange={(event) => setMcodeRefreshToken(event.target.value)}
                  placeholder="mmort_..."
                />
              </div>
              <label className="flex items-start gap-2 text-[11px] leading-5 text-muted-foreground">
                <Checkbox
                  checked={mcodeRotate}
                  disabled={mcodeBusy}
                  onCheckedChange={(checked) => setMcodeRotate(checked === true)}
                />
                <span>{t("accounts.mcodeRotateHelp")}</span>
              </label>
              <Button size="sm" disabled={mcodeBusy} onClick={() => void submitMcodeToken()}>
                {t("accounts.mcodeImport")}
              </Button>
            </div>
          )}

          <div className="space-y-2 rounded-md border border-border/60 p-3">
            <Label htmlFor="mcode-local-path">{t("accounts.mcodeLocalTitle")}</Label>
            <Input
              id="mcode-local-path"
              className="font-mono text-[11px]"
              disabled={mcodeLocalBusy}
              value={mcodeLocalPath}
              onChange={(event) => setMcodeLocalPath(event.target.value)}
              placeholder={t("accounts.mcodeLocalPlaceholder")}
            />
            <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.mcodeLocalHelp")}</p>
            <Button size="sm" variant="secondary" disabled={mcodeLocalBusy} onClick={() => void runMcodeLocalImport()}>
              {t("accounts.mcodeLocalAction")}
            </Button>
            {mcodeLocalResults ? (
              <ul className="space-y-1 text-[11px]">
                {mcodeLocalResults.map((item) => (
                  <li key={item.path} className="flex items-center justify-between gap-2">
                    <span className="truncate font-mono text-muted-foreground">{item.path}</span>
                    <span
                      className={cn(
                        "shrink-0",
                        item.status === "added" && "text-quota-product-1",
                        item.status === "failed" && "text-destructive",
                      )}
                    >
                      {item.status}
                      {item.error ? `: ${item.error}` : ""}
                    </span>
                  </li>
                ))}
              </ul>
            ) : null}
          </div>

          <DialogFooter>
            <Button variant="secondary" size="sm" onClick={() => handleMcodeOpenChange(false)}>
              {t("common.close")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={browserOpen} onOpenChange={handleBrowserOpenChange}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>{t("accounts.browserLoginTitle")}</DialogTitle>
            <DialogDescription>{t("accounts.browserLoginDescription")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-3">
            <div className="space-y-2">
              <Label htmlFor="browser-login-site">{t("accounts.browserLoginSite")}</Label>
              <Select
                ariaLabel={t("accounts.browserLoginSite")}
                disabled={browserBusy}
                value={browserSite}
                onChange={(value) => setBrowserSite(value as BrowserLoginSite)}
                options={browserSiteOptions}
              />
              <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.browserLoginSiteHelp")}</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="browser-login-region">{t("accounts.region")}</Label>
              <Select
                ariaLabel={t("accounts.region")}
                disabled={browserBusy}
                value={browserRegion}
                onChange={(value) => setBrowserRegion(value as AccountRegion)}
                options={browserRegionOptions}
              />
              <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.browserLoginRegionHelp")}</p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="browser-login-proxy">{t("accounts.browserLoginProxy")}</Label>
              <Input
                id="browser-login-proxy"
                className="font-mono text-[11px]"
                disabled={browserBusy}
                value={browserProxy}
                onChange={(event) => setBrowserProxy(event.target.value)}
                placeholder={t("accounts.browserLoginProxyPlaceholder")}
              />
              <p className="text-[11px] leading-5 text-muted-foreground">{t("accounts.browserLoginProxyHelp")}</p>
            </div>
            {browserBusy ? (
              <p className="flex items-center gap-2 text-xs text-muted-foreground" aria-live="polite">
                <Spinner className="size-3.5" />
                {t("accounts.browserLoginPending")}
              </p>
            ) : null}
          </div>
          <DialogFooter>
            <Button variant="secondary" size="sm" onClick={closeBrowserDialog}>
              {t("common.cancel")}
            </Button>
            <Button size="sm" disabled={browserBusy} onClick={() => void startBrowserLogin()}>
              <Globe />
              {t("accounts.browserLoginStart")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={exportOpen} onOpenChange={setExportOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("accounts.exportTitle")}</DialogTitle>
            <DialogDescription>{t("accounts.exportDescription")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="export-limit">{t("accounts.exportCount")}</Label>
            <Input
              id="export-limit"
              type="number"
              min={1}
              max={10000}
              value={exportLimit}
              onChange={(event) => {
                const parsed = Number(event.target.value);
                // A cleared or malformed field would otherwise export a single
                // record; fall back to the same default the dialog opens with.
                setExportLimit(Number.isFinite(parsed) && parsed > 0 ? parsed : 10000);
              }}
            />
          </div>
          <DialogFooter>
            <Button variant="secondary" size="sm" onClick={() => setExportOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button size="sm" disabled={exportBusy} onClick={() => void runExport()}>
              {t("accounts.exportAuth")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={cleanupOpen} onOpenChange={setCleanupOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("accounts.cleanupTitle", { count: summary.invalid + summary.disabled })}</DialogTitle>
            <DialogDescription>{t("accounts.cleanupDescription")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            {[
              { value: "invalid", label: t("accounts.statusInvalid") },
              { value: "disabled", label: t("accounts.statusDisabled") },
              { value: "cooldown", label: t("accounts.statusCooldown") },
            ].map((option) => (
              <label key={option.value} className="flex items-center gap-2 text-xs">
                <Checkbox
                  checked={cleanupStates.includes(option.value)}
                  onCheckedChange={(checked) =>
                    setCleanupStates((current) =>
                      checked === true ? [...current, option.value] : current.filter((item) => item !== option.value),
                    )
                  }
                />
                {option.label}
              </label>
            ))}
          </div>
          <DialogFooter>
            <Button variant="secondary" size="sm" onClick={() => setCleanupOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              size="sm"
              className="bg-destructive text-white hover:bg-destructive/90"
              disabled={cleanupMutation.isPending}
              onClick={() => {
                if (cleanupStates.length === 0) {
                  toast.error(t("accounts.cleanupEmpty"));
                  return;
                }
                cleanupMutation.mutate();
              }}
            >
              {t("accounts.cleanupStart")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={concurrencyOpen} onOpenChange={setConcurrencyOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("accounts.batchConcurrencyTitle", { count: selected.size })}</DialogTitle>
            <DialogDescription>{t("accounts.batchConcurrencyDescription")}</DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Label htmlFor="batch-concurrency">{t("accounts.maxConcurrent")}</Label>
            <Input
              id="batch-concurrency"
              type="number"
              min={1}
              max={256}
              value={concurrencyValue}
              onChange={(event) =>
                // Clamped here so the submit always carries the number the
                // field shows — a cleared input must not fall back to the
                // backend default.
                setConcurrencyValue(Math.max(1, Math.trunc(Number(event.target.value) || 1)))
              }
            />
          </div>
          <DialogFooter>
            <Button variant="secondary" size="sm" onClick={() => setConcurrencyOpen(false)}>
              {t("common.cancel")}
            </Button>
            <Button
              size="sm"
              disabled={batchMutation.isPending}
              onClick={() =>
                batchMutation.mutate({ action: "concurrency", ids: [...selected], maxConcurrent: concurrencyValue })
              }
            >
              {t("common.apply")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={deleteTarget !== null} onOpenChange={(open) => (!open ? setDeleteTarget(null) : undefined)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("accounts.deleteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>
              {deleteTarget?.name || deleteTarget?.tokenMasked} · {t("accounts.deleteDescription")}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              disabled={deleteMutation.isPending}
              onClick={() => deleteTarget && deleteMutation.mutate(deleteTarget.id)}
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={batchDeleteOpen} onOpenChange={setBatchDeleteOpen}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("accounts.batchDeleteTitle", { count: selected.size })}</AlertDialogTitle>
            <AlertDialogDescription>{t("accounts.batchDeleteDescription")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("common.cancel")}</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-white hover:bg-destructive/90"
              disabled={batchMutation.isPending}
              onClick={() => batchMutation.mutate({ action: "delete", ids: [...selected] })}
            >
              {t("common.delete")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}

function AccountMetricPanel({
  tone,
  icon,
  loading,
  label,
  value,
  detail,
}: {
  tone: string;
  icon: React.ReactNode;
  loading: boolean;
  label: string;
  value: string;
  detail: string;
}) {
  return (
    <article className="flex min-h-24 items-center gap-3 rounded-lg bg-card p-3 sm:gap-4 sm:p-4" aria-busy={loading}>
      <span className={cn("flex size-8 shrink-0 items-center justify-center rounded-md bg-secondary/70 sm:size-9 [&_svg]:size-4", tone)}>
        {icon}
      </span>
      <div className="min-w-0">
        <p className="truncate text-xs text-muted-foreground">{label}</p>
        <p className="mt-1 text-xl font-medium tabular-nums">{loading ? <Spinner /> : value}</p>
        <p className="mt-0.5 truncate text-[10px] text-muted-foreground">{detail}</p>
      </div>
    </article>
  );
}

function AccountsTable({
  items,
  selected,
  allPageSelected,
  skipZeroCredit,
  onToggleAccount,
  onTogglePage,
  onEdit,
  onProbe,
  onQuota,
  onSignin,
  onCredit,
  onRelogin,
  onMCodeRefresh,
  onClearCooldown,
  onToggleEnabled,
  onDelete,
}: {
  items: AccountDTO[];
  selected: Set<string>;
  allPageSelected: boolean;
  /** Whether the routing guard is actually acting on a zero balance. */
  skipZeroCredit: boolean;
  onToggleAccount: (id: string, checked: boolean) => void;
  onTogglePage: (checked: boolean) => void;
  onEdit: (account: AccountDTO) => void;
  onProbe: (id: string) => void;
  onQuota: (id: string) => void;
  onSignin: (id: string) => void;
  onCredit: (id: string) => void;
  onRelogin: (id: string) => void;
  onMCodeRefresh: (id: string) => void;
  onClearCooldown: (id: string) => void;
  onToggleEnabled: (account: AccountDTO) => void;
  onDelete: (account: AccountDTO) => void;
}) {
  const { t, i18n } = useTranslation();
  const { sort } = useTableSort();

  const sorted = useMemo(() => {
    if (!sort.field) return items;
    const factor = sort.order === "asc" ? 1 : -1;
    return [...items].sort((a, b) => {
      const left = readField(a, sort.field);
      const right = readField(b, sort.field);
      if (typeof left === "number" && typeof right === "number") return (left - right) * factor;
      return String(left).localeCompare(String(right)) * factor;
    });
  }, [items, sort]);

  return (
    <Table className="md:min-w-[1000px]">
      <TableHeader>
        <TableRow>
          <TableHead className="px-2">
            <Checkbox
              checked={allPageSelected ? true : selected.size > 0 ? "indeterminate" : false}
              onCheckedChange={(checked) => onTogglePage(checked === true)}
              aria-label={t("common.selectPage")}
            />
          </TableHead>
          <SortableTableHead field="name">
            {t("accounts.account")}
          </SortableTableHead>
          <TableHead className="hidden whitespace-nowrap md:table-cell">{t("accounts.type")}</TableHead>
          <SortableTableHead field="status" align="center" className="whitespace-nowrap">
            {t("accounts.status")}
          </SortableTableHead>
          <TableHead className="hidden whitespace-nowrap md:table-cell">{t("accounts.subscription")}</TableHead>
          <TableHead className="hidden whitespace-nowrap md:table-cell">{t("accounts.signin")}</TableHead>
          <TableHead className="whitespace-nowrap">{t("accounts.credit")}</TableHead>
          <TableHead className="hidden whitespace-nowrap md:table-cell">{t("accounts.quota")}</TableHead>
          <TableHead className="hidden whitespace-nowrap md:table-cell">{t("accounts.priority")}</TableHead>
          <SortableTableHead field="createdAt" initialOrder="desc" className="hidden whitespace-nowrap md:table-cell">
            {t("accounts.createdAt")}
          </SortableTableHead>
          <TableActionHead />
        </TableRow>
      </TableHeader>
      <TableBody>
        {sorted.map((account) => (
          <TableRow key={account.id} data-state={selected.has(account.id) ? "selected" : undefined}>
            <TableCell className="px-2">
              <Checkbox
                checked={selected.has(account.id)}
                onCheckedChange={(checked) => onToggleAccount(account.id, checked === true)}
                aria-label={account.name}
              />
            </TableCell>
            <TableCell>
              <AccountNameCell account={account} />
            </TableCell>
            <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground md:table-cell">
              {account.kind === "token" ? "Token" : t("accounts.providerMiniMax")}
            </TableCell>
            <TableCell>
              <AccountStatusCell account={account} />
            </TableCell>
            <TableCell className="hidden whitespace-nowrap md:table-cell">
              <AccountPlanCell account={account} />
            </TableCell>
            <TableCell className="hidden md:table-cell">
              <AccountSigninCell account={account} />
            </TableCell>
            <TableCell>
              <AccountCreditCell account={account} enforced={skipZeroCredit} />
            </TableCell>
            <TableCell className="hidden md:table-cell">
              <AccountQuotaCell quota={account.quota} />
            </TableCell>
            <TableCell className="hidden md:table-cell">
              <AccountRoutingCell account={account} />
            </TableCell>
            <TableCell className="hidden whitespace-nowrap text-xs text-muted-foreground md:table-cell">
              {formatDateTime(account.createdAt, i18n.language)}
            </TableCell>
            <TableActionCell>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon" className="size-7 text-muted-foreground" aria-label={t("common.actions")}>
                    <Pencil />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent className="w-48">
                  <DropdownMenuItem onClick={() => onEdit(account)}>
                    <Pencil />
                    {t("common.edit")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => onSignin(account.id)}>
                    <CalendarCheck />
                    {t("accounts.signinNow")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => onCredit(account.id)}>
                    <Coins />
                    {t("accounts.refreshCredit")}
                  </DropdownMenuItem>
                  {account.kind === "mcode" ? (
                    <DropdownMenuItem onClick={() => onMCodeRefresh(account.id)}>
                      <RefreshCw />
                      {t("accounts.mcodeRefreshNow")}
                    </DropdownMenuItem>
                  ) : (
                    <DropdownMenuItem onClick={() => onRelogin(account.id)}>
                      <KeyRound />
                      {t("accounts.reloginNow")}
                    </DropdownMenuItem>
                  )}
                  <DropdownMenuItem onClick={() => onQuota(account.id)}>
                    <RefreshCw />
                    {t("accounts.refreshQuota")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => onProbe(account.id)}>
                    <Activity />
                    {t("accounts.probe")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onClick={() => onClearCooldown(account.id)}>
                    <TimerOff />
                    {t("accounts.clearCooldown")}
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onClick={() => onToggleEnabled(account)}>
                    {account.enabled ? <PowerOff /> : <Power />}
                    {account.enabled ? t("accounts.disable") : t("accounts.enable")}
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem className="text-destructive" onClick={() => onDelete(account)}>
                    <Trash2 />
                    {t("common.delete")}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </TableActionCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

function readField(account: AccountDTO, field: string): string | number {
  switch (field) {
    case "name":
      return account.name || account.identifier || account.tokenMasked;
    case "status":
      return account.status;
    case "priority":
      return account.priority;
    case "createdAt":
      return account.createdAt;
    case "lastUsedAt":
      return account.lastUsedAt;
    default:
      return account.id;
  }
}

