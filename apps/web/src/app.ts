import {
  ApiClient,
  ApiDenialError,
  decodeBase64Utf8,
} from "./api";
import {
  DENIAL_EXPLANATIONS,
  formatStorageLocation,
  type AccountMatrixView,
  type ApiBootstrap,
  type AppEvent,
  type DenialReason,
  type ItemDetailView,
  type PublishAudience,
  type PublishPreviewView,
  type RecoveryCeremonyView,
  type RecoveryUnlockView,
  type RevocationPreviewView,
  type RevocationScope,
  type ZoneAccessLevel,
  type ZoneSlug,
  type ZoneView,
} from "./types";

interface TauriInternals {
  invoke?: <T>(command: string) => Promise<T>;
}

interface WindowWithTauri extends Window {
  __TAURI_INTERNALS__?: TauriInternals;
}

interface OpenItemState {
  detail: ItemDetailView;
  plaintext: string;
}

interface AppState {
  client: ApiClient | null;
  unsubscribeEvents: (() => void) | null;
  matrix: AccountMatrixView | null;
  selectedZone: ZoneSlug;
  zoneView: ZoneView | null;
  openItem: OpenItemState | null;
  publishPreview: PublishPreviewView | null;
  revokePreview: RevocationPreviewView | null;
  recoveryStatus: RecoveryCeremonyView | null;
  issuedShares: string[];
  recoveryUnlock: RecoveryUnlockView | null;
}

const state: AppState = {
  client: null,
  unsubscribeEvents: null,
  matrix: null,
  selectedZone: "public-town",
  zoneView: null,
  openItem: null,
  publishPreview: null,
  revokePreview: null,
  recoveryStatus: null,
  issuedShares: [],
  recoveryUnlock: null,
};

function requireElement<T extends HTMLElement>(
  id: string,
  ctor: abstract new (...args: never[]) => T,
): T {
  const el = document.getElementById(id);
  if (!(el instanceof ctor)) {
    throw new Error(`Missing or mismatched DOM element: #${id}`);
  }
  return el;
}

const dom = {
  sessionSummary: requireElement("session-summary", HTMLDivElement),
  refreshBtn: requireElement("refresh-btn", HTMLButtonElement),
  clearSessionBtn: requireElement("clear-session-btn", HTMLButtonElement),
  offlineBanner: requireElement("offline-banner", HTMLDivElement),
  wipeNotice: requireElement("wipe-notice", HTMLDivElement),
  connectSection: requireElement("connect-section", HTMLElement),
  connectForm: requireElement("connect-form", HTMLFormElement),
  apiBaseUrlInput: requireElement("api-base-url", HTMLInputElement),
  bearerTokenInput: requireElement("bearer-token", HTMLInputElement),
  connectError: requireElement("connect-error", HTMLDivElement),
  workspaceGrid: requireElement("workspace-grid", HTMLDivElement),
  vaultMeta: requireElement("vault-meta", HTMLDivElement),
  matrixTbody: requireElement("matrix-tbody", HTMLTableSectionElement),
  zoneMeta: requireElement("zone-meta", HTMLDivElement),
  zoneDenial: requireElement("zone-denial", HTMLDivElement),
  lookupForm: requireElement("lookup-form", HTMLFormElement),
  lookupItemIdInput: requireElement("lookup-item-id", HTMLInputElement),
  zoneItems: requireElement("zone-items", HTMLUListElement),
  closeItemBtn: requireElement("close-item-btn", HTMLButtonElement),
  itemDenial: requireElement("item-denial", HTMLDivElement),
  itemEmpty: requireElement("item-empty", HTMLDivElement),
  itemDetail: requireElement("item-detail", HTMLDivElement),
  itemId: requireElement("item-id", HTMLElement),
  itemZone: requireElement("item-zone", HTMLElement),
  itemRevision: requireElement("item-revision", HTMLElement),
  itemAudience: requireElement("item-audience", HTMLElement),
  itemReadersLabel: requireElement("item-readers-label", HTMLElement),
  itemReaders: requireElement("item-readers", HTMLElement),
  itemPlaintext: requireElement("item-plaintext", HTMLPreElement),
  publishError: requireElement("publish-error", HTMLDivElement),
  publishSuccess: requireElement("publish-success", HTMLDivElement),
  publishZone: requireElement("publish-zone", HTMLSelectElement),
  publishRecipients: requireElement("publish-recipients", HTMLInputElement),
  publishPlaintext: requireElement("publish-plaintext", HTMLTextAreaElement),
  publishPreviewBtn: requireElement("publish-preview-btn", HTMLButtonElement),
  publishPreviewPanel: requireElement("publish-preview-panel", HTMLDivElement),
  publishPreviewAudience: requireElement("publish-preview-audience", HTMLElement),
  publishPreviewStorage: requireElement("publish-preview-storage", HTMLElement),
  publishPreviewRecipients: requireElement("publish-preview-recipients", HTMLElement),
  publishPreviewWarnings: requireElement("publish-preview-warnings", HTMLUListElement),
  publishAck: requireElement("publish-ack", HTMLInputElement),
  publishConfirmBtn: requireElement("publish-confirm-btn", HTMLButtonElement),
  revokeError: requireElement("revoke-error", HTMLDivElement),
  revokeSuccess: requireElement("revoke-success", HTMLDivElement),
  revokeTarget: requireElement("revoke-target", HTMLSelectElement),
  revokeScope: requireElement("revoke-scope", HTMLSelectElement),
  revokePreviewBtn: requireElement("revoke-preview-btn", HTMLButtonElement),
  revokePreviewPanel: requireElement("revoke-preview-panel", HTMLDivElement),
  revokePreviewHeadline: requireElement("revoke-preview-headline", HTMLElement),
  revokePreviewZones: requireElement("revoke-preview-zones", HTMLDivElement),
  revokePreviewConsequences: requireElement("revoke-preview-consequences", HTMLUListElement),
  revokeAck: requireElement("revoke-ack", HTMLInputElement),
  revokeConfirmBtn: requireElement("revoke-confirm-btn", HTMLButtonElement),
  recoveryError: requireElement("recovery-error", HTMLDivElement),
  recoverySuccess: requireElement("recovery-success", HTMLDivElement),
  recoveryStatusSummary: requireElement("recovery-status-summary", HTMLDivElement),
  recoveryWarnings: requireElement("recovery-warnings", HTMLUListElement),
  recoveryIssueBtn: requireElement("recovery-issue-btn", HTMLButtonElement),
  recoveryActivateBtn: requireElement("recovery-activate-btn", HTMLButtonElement),
  recoveryCancelBtn: requireElement("recovery-cancel-btn", HTMLButtonElement),
  recoveryIssuedBox: requireElement("recovery-issued-box", HTMLDivElement),
  recoveryClearSharesBtn: requireElement("recovery-clear-shares-btn", HTMLButtonElement),
  recoveryIssuedList: requireElement("recovery-issued-list", HTMLOListElement),
  recoveryConfirmInput: requireElement("recovery-confirm-input", HTMLInputElement),
  recoveryConfirmBtn: requireElement("recovery-confirm-btn", HTMLButtonElement),
  drillShare1: requireElement("drill-share-1", HTMLInputElement),
  drillShare2: requireElement("drill-share-2", HTMLInputElement),
  drillShare3: requireElement("drill-share-3", HTMLInputElement),
  recoveryFillDrillBtn: requireElement("recovery-fill-drill-btn", HTMLButtonElement),
  recoveryDrillBtn: requireElement("recovery-drill-btn", HTMLButtonElement),
  unlockShare1: requireElement("unlock-share-1", HTMLInputElement),
  unlockShare2: requireElement("unlock-share-2", HTMLInputElement),
  unlockShare3: requireElement("unlock-share-3", HTMLInputElement),
  recoveryUnlockBtn: requireElement("recovery-unlock-btn", HTMLButtonElement),
  recoveryUnlockResult: requireElement("recovery-unlock-result", HTMLDivElement),
  recoveryUnlockedIdentity: requireElement("recovery-unlocked-identity", HTMLElement),
  recoveryUnlockedVault: requireElement("recovery-unlocked-vault", HTMLElement),
  recoveryUnlockedRevision: requireElement("recovery-unlocked-revision", HTMLElement),
  recoveryUnlockedWarning: requireElement("recovery-unlocked-warning", HTMLDivElement),
};

function formatDenial(reason: DenialReason): string {
  return `${reason}: ${DENIAL_EXPLANATIONS[reason]}`;
}

function formatError(err: unknown, fallback: string): string {
  if (err instanceof ApiDenialError) {
    return formatDenial(err.denial);
  }
  return err instanceof Error ? err.message : fallback;
}

function showAlert(el: HTMLElement, message: string | null): void {
  if (message === null) {
    el.textContent = "";
    el.hidden = true;
  } else {
    el.textContent = message;
    el.hidden = false;
  }
}

function updateOfflineBanner(reachable: boolean, banner: string | null): void {
  if (!reachable) {
    dom.offlineBanner.textContent = banner ?? "Authority unreachable — public Town only";
    dom.offlineBanner.hidden = false;
  } else {
    dom.offlineBanner.textContent = "";
    dom.offlineBanner.hidden = true;
  }
}

function wipeOpenItem(notice?: string): void {
  state.openItem = null;
  dom.itemId.textContent = "";
  dom.itemZone.textContent = "";
  dom.itemRevision.textContent = "";
  dom.itemAudience.textContent = "";
  dom.itemReaders.innerHTML = "";
  dom.itemPlaintext.textContent = "";
  dom.itemReadersLabel.hidden = true;
  dom.itemReaders.hidden = true;
  dom.itemDetail.hidden = true;
  dom.closeItemBtn.hidden = true;
  dom.itemEmpty.hidden = false;
  if (notice !== undefined) {
    showAlert(dom.wipeNotice, notice);
  }
}

function renderOpenItem(): void {
  if (state.openItem === null) {
    dom.itemDetail.hidden = true;
    dom.closeItemBtn.hidden = true;
    dom.itemEmpty.hidden = false;
    return;
  }
  const { detail, plaintext } = state.openItem;
  dom.itemId.textContent = detail.objectId;
  dom.itemZone.textContent = detail.zone;
  dom.itemRevision.textContent = String(detail.revision);
  dom.itemAudience.textContent = detail.audienceLabel;
  dom.itemPlaintext.textContent = plaintext;

  dom.itemReaders.innerHTML = "";
  if (detail.readers !== null && detail.readers.length > 0) {
    const ul = document.createElement("ul");
    ul.className = "reader-list";
    for (const reader of detail.readers) {
      const li = document.createElement("li");
      li.textContent = reader;
      ul.appendChild(li);
    }
    dom.itemReaders.appendChild(ul);
    dom.itemReadersLabel.hidden = false;
    dom.itemReaders.hidden = false;
  } else {
    dom.itemReadersLabel.hidden = true;
    dom.itemReaders.hidden = true;
  }

  dom.itemEmpty.hidden = true;
  dom.itemDetail.hidden = false;
  dom.closeItemBtn.hidden = false;
}

function renderLevelCell(level: ZoneAccessLevel): HTMLTableCellElement {
  const td = document.createElement("td");
  const badge = document.createElement("span");
  if (level.level === "denied") {
    badge.className = "level-badge level-denied";
    badge.textContent = `denied (${level.reason})`;
    badge.title = DENIAL_EXPLANATIONS[level.reason];
  } else {
    badge.className = "level-badge level-granted";
    badge.textContent = level.level;
  }
  td.appendChild(badge);
  return td;
}

function renderMatrix(): void {
  const matrix = state.matrix;
  if (!matrix) {
    return;
  }

  dom.sessionSummary.textContent = matrix.selectedAccount
    ? `Active: ${matrix.selectedAccount}`
    : "No active account";
  dom.vaultMeta.textContent = `Vault ${matrix.vaultId} · rev ${String(matrix.revision)}`;
  updateOfflineBanner(matrix.authorityReachable, matrix.offlineBanner);

  dom.matrixTbody.innerHTML = "";
  for (const row of matrix.rows) {
    const tr = document.createElement("tr");

    const th = document.createElement("th");
    th.scope = "row";
    const accountBtn = document.createElement("button");
    accountBtn.type = "button";
    accountBtn.className = "btn-account";
    const isSelected = matrix.selectedAccount === row.account;
    accountBtn.setAttribute("aria-pressed", isSelected ? "true" : "false");
    accountBtn.dataset["account"] = row.account;
    accountBtn.textContent = row.account;
    accountBtn.addEventListener("click", () => {
      void handleSelectAccount(row.account);
    });
    th.appendChild(accountBtn);
    tr.appendChild(th);

    tr.appendChild(renderLevelCell(row.townPublic));
    tr.appendChild(renderLevelCell(row.townRestricted));
    tr.appendChild(renderLevelCell(row.castle));
    tr.appendChild(renderLevelCell(row.keep));

    const rolesTd = document.createElement("td");
    const roles: string[] = [];
    if (row.isPrincipal) roles.push("principal");
    if (row.isDelegate) roles.push("delegate");
    if (row.isPublisher) roles.push("publisher");
    rolesTd.textContent = roles.length > 0 ? roles.join(", ") : "member";
    tr.appendChild(rolesTd);

    dom.matrixTbody.appendChild(tr);
  }
}

function renderZone(): void {
  const zone = state.zoneView;
  if (!zone) {
    dom.zoneMeta.textContent = "Select a zone column to inspect storage and items.";
    dom.zoneItems.innerHTML = "";
    showAlert(dom.zoneDenial, null);
    return;
  }

  updateOfflineBanner(zone.authorityReachable, zone.offlineBanner);

  dom.zoneMeta.innerHTML = "";
  const lines = [
    `Zone: ${zone.zone}`,
    `Storage: ${formatStorageLocation(zone.storageLocation)}`,
    `Fenced: ${zone.fenced ? "yes" : "no"}`,
    `Allowed actions: ${zone.allowedActions.length > 0 ? zone.allowedActions.join(", ") : "none"}`,
  ];
  for (const line of lines) {
    const div = document.createElement("div");
    div.textContent = line;
    dom.zoneMeta.appendChild(div);
  }

  if (zone.denial !== null) {
    showAlert(dom.zoneDenial, formatDenial(zone.denial));
  } else {
    showAlert(dom.zoneDenial, null);
  }

  dom.zoneItems.innerHTML = "";
  if (zone.items.length === 0) {
    const li = document.createElement("li");
    li.className = "muted";
    li.textContent = "No visible items in this zone.";
    dom.zoneItems.appendChild(li);
    return;
  }

  for (const item of zone.items) {
    const li = document.createElement("li");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "item-btn";
    btn.dataset["itemId"] = item.objectId;

    const idSpan = document.createElement("span");
    idSpan.className = "item-btn-id";
    idSpan.textContent = item.objectId;

    const metaSpan = document.createElement("span");
    metaSpan.className = "item-btn-meta";
    metaSpan.textContent = `${item.audienceLabel} · rev ${String(item.revision)}`;

    btn.appendChild(idSpan);
    btn.appendChild(metaSpan);
    btn.addEventListener("click", () => {
      void handleOpenItem(item.objectId, state.selectedZone === "public-town");
    });

    li.appendChild(btn);
    dom.zoneItems.appendChild(li);
  }
}

function renderRevokeTargets(): void {
  const matrix = state.matrix;
  if (!matrix) {
    return;
  }
  const previous = dom.revokeTarget.value;
  dom.revokeTarget.innerHTML = "";
  for (const row of matrix.rows) {
    const opt = document.createElement("option");
    opt.value = row.account;
    opt.textContent = row.isPrincipal ? `${row.account} (principal)` : row.account;
    dom.revokeTarget.appendChild(opt);
  }
  if (matrix.rows.some((row) => row.account === previous)) {
    dom.revokeTarget.value = previous;
  } else {
    const nonPrincipal = matrix.rows.find((row) => !row.isPrincipal);
    if (nonPrincipal) {
      dom.revokeTarget.value = nonPrincipal.account;
    }
  }
}

function renderPublishPreview(): void {
  const preview = state.publishPreview;
  if (!preview) {
    dom.publishPreviewPanel.hidden = true;
    dom.publishAck.checked = false;
    dom.publishConfirmBtn.disabled = true;
    return;
  }
  dom.publishPreviewAudience.textContent = preview.audienceLabel;
  dom.publishPreviewStorage.textContent = formatStorageLocation(preview.storageLocation);
  dom.publishPreviewRecipients.textContent =
    preview.recipients !== null ? preview.recipients.join(", ") : "Anonymous / public";
  dom.publishPreviewWarnings.innerHTML = "";
  for (const warning of preview.warnings) {
    const li = document.createElement("li");
    li.textContent = warning;
    dom.publishPreviewWarnings.appendChild(li);
  }
  dom.publishAck.checked = false;
  dom.publishConfirmBtn.disabled = true;
  dom.publishPreviewPanel.hidden = false;
}

function renderRevokePreview(): void {
  const preview = state.revokePreview;
  if (!preview) {
    dom.revokePreviewPanel.hidden = true;
    dom.revokeAck.checked = false;
    dom.revokeConfirmBtn.disabled = true;
    return;
  }
  dom.revokePreviewHeadline.textContent = preview.headline;
  dom.revokePreviewZones.textContent = `Target: ${preview.targetAccount} · Affected zones: ${
    preview.affectedZones.length > 0 ? preview.affectedZones.join(", ") : "none"
  }`;
  dom.revokePreviewConsequences.innerHTML = "";
  for (const item of preview.consequences) {
    const li = document.createElement("li");
    li.textContent = item;
    dom.revokePreviewConsequences.appendChild(li);
  }
  dom.revokeAck.checked = false;
  dom.revokeConfirmBtn.disabled = true;
  dom.revokePreviewPanel.hidden = false;
}

function clearIssuedShares(): void {
  state.issuedShares = [];
  dom.recoveryIssuedList.innerHTML = "";
  dom.recoveryIssuedBox.hidden = true;
  dom.recoveryFillDrillBtn.disabled = true;
}

function renderIssuedShares(): void {
  dom.recoveryIssuedList.innerHTML = "";
  if (state.issuedShares.length === 0) {
    dom.recoveryIssuedBox.hidden = true;
    dom.recoveryFillDrillBtn.disabled = true;
    return;
  }
  for (const share of state.issuedShares) {
    const li = document.createElement("li");
    li.textContent = share;
    dom.recoveryIssuedList.appendChild(li);
  }
  dom.recoveryIssuedBox.hidden = false;
  dom.recoveryFillDrillBtn.disabled = state.issuedShares.length < 3;
}

function renderRecoveryStatus(): void {
  const status = state.recoveryStatus;
  dom.recoveryStatusSummary.innerHTML = "";
  dom.recoveryWarnings.innerHTML = "";
  if (!status) {
    const div = document.createElement("div");
    div.textContent = "Recovery ceremony status unavailable.";
    dom.recoveryStatusSummary.appendChild(div);
    return;
  }
  const lines = [
    `Active generation: ${status.activeGeneration !== null ? String(status.activeGeneration) : "none"}`,
    `Pending generation: ${status.pendingGeneration !== null ? String(status.pendingGeneration) : "none"}`,
    `Confirmations: confirmed ${String(status.confirmedShareIds.length)} / ${String(status.requiredConfirmations)}`,
    `3-of-5 drill passed: ${status.drilled ? "yes" : "no"}`,
    `Can activate: ${status.canActivate ? "yes" : "no"}`,
    `Principal ceremony authority: ${status.canAdminister ? "yes" : "no"}`,
  ];
  for (const line of lines) {
    const div = document.createElement("div");
    div.textContent = line;
    dom.recoveryStatusSummary.appendChild(div);
  }
  for (const warning of status.distributionWarnings) {
    const li = document.createElement("li");
    li.textContent = warning;
    dom.recoveryWarnings.appendChild(li);
  }
}

function renderRecoveryUnlock(): void {
  const unlock = state.recoveryUnlock;
  if (!unlock) {
    dom.recoveryUnlockResult.hidden = true;
    return;
  }
  dom.recoveryUnlockedIdentity.textContent = unlock.recoveredIdentity;
  dom.recoveryUnlockedVault.textContent = unlock.vaultId;
  dom.recoveryUnlockedRevision.textContent = String(unlock.revision);
  dom.recoveryUnlockedWarning.textContent = unlock.warning;
  dom.recoveryUnlockResult.hidden = false;
}

function buildPublishAudience(): PublishAudience {
  const zone = dom.publishZone.value;
  switch (zone) {
    case "public-town":
      return { kind: "publicTown" };
    case "restricted-town":
      return { kind: "restrictedTown" };
    case "keep":
      return { kind: "keep" };
    case "castle": {
      const accounts = dom.publishRecipients.value
        .split(",")
        .map((s) => s.trim())
        .filter((s) => s.length > 0);
      if (accounts.length > 0) {
        return { kind: "castleAccounts", accounts };
      }
      return { kind: "castle" };
    }
    default:
      return { kind: "publicTown" };
  }
}

async function refreshRecoveryStatus(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  try {
    state.recoveryStatus = await client.getRecoveryStatus();
  } catch {
    state.recoveryStatus = null;
  }
  renderRecoveryStatus();
}

async function refreshAll(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  try {
    const [matrix, zoneView] = await Promise.all([
      client.getMatrix(),
      client.inspectZone(state.selectedZone),
    ]);
    state.matrix = matrix;
    state.zoneView = zoneView;
    renderMatrix();
    renderRevokeTargets();
    renderZone();
    await refreshRecoveryStatus();
  } catch (err: unknown) {
    if (err instanceof ApiDenialError) {
      if (err.denial === "authorityUnreachable") {
        updateOfflineBanner(false, null);
      }
      showAlert(dom.zoneDenial, formatDenial(err.denial));
    } else {
      const msg = err instanceof Error ? err.message : "Failed to refresh vault state.";
      showAlert(dom.zoneDenial, msg);
    }
  }
}

async function handleSelectAccount(account: string): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  wipeOpenItem("Account switched — open plaintext wiped.");
  showAlert(dom.itemDenial, null);
  state.publishPreview = null;
  state.revokePreview = null;
  renderPublishPreview();
  renderRevokePreview();
  clearIssuedShares();
  try {
    await client.selectAccount(account);
    await refreshAll();
  } catch (err: unknown) {
    if (err instanceof ApiDenialError) {
      showAlert(dom.zoneDenial, formatDenial(err.denial));
    } else {
      const msg = err instanceof Error ? err.message : "Failed to switch account.";
      showAlert(dom.zoneDenial, msg);
    }
  }
}

async function handleClearSession(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  wipeOpenItem("Session cleared — open plaintext wiped.");
  showAlert(dom.itemDenial, null);
  state.publishPreview = null;
  state.revokePreview = null;
  renderPublishPreview();
  renderRevokePreview();
  clearIssuedShares();
  try {
    await client.clearSession();
    await refreshAll();
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : "Failed to clear session.";
    showAlert(dom.zoneDenial, msg);
  }
}

async function handleInspectZone(zone: ZoneSlug): Promise<void> {
  state.selectedZone = zone;
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.zoneDenial, null);
  try {
    state.zoneView = await client.inspectZone(zone);
    renderZone();
  } catch (err: unknown) {
    if (err instanceof ApiDenialError) {
      if (err.denial === "authorityUnreachable") {
        updateOfflineBanner(false, null);
      }
      showAlert(dom.zoneDenial, formatDenial(err.denial));
    } else {
      const msg = err instanceof Error ? err.message : "Failed to inspect zone.";
      showAlert(dom.zoneDenial, msg);
    }
  }
}

async function handleOpenItem(id: string, isPublicTown: boolean): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.wipeNotice, null);
  showAlert(dom.itemDenial, null);
  try {
    const resp = isPublicTown
      ? await client.openPublicTownItem(id)
      : await client.openItem(id);
    state.openItem = {
      detail: resp.detail,
      plaintext: decodeBase64Utf8(resp.contentBase64),
    };
    renderOpenItem();
  } catch (err: unknown) {
    wipeOpenItem();
    if (err instanceof ApiDenialError) {
      showAlert(dom.itemDenial, formatDenial(err.denial));
    } else {
      const msg = err instanceof Error ? err.message : "Failed to open item.";
      showAlert(dom.itemDenial, msg);
    }
  }
}

function handleSseEvent(event: AppEvent): void {
  switch (event.type) {
    case "sessionRevoked":
      wipeOpenItem(`Session revoked (${formatDenial(event.reason)}) — open plaintext wiped.`);
      void refreshAll();
      break;
    case "sessionSwitched":
      wipeOpenItem("Session switched — open plaintext wiped.");
      void refreshAll();
      break;
    case "revisionChanged":
      void refreshAll();
      break;
  }
}

async function connectWithBootstrap(bootstrap: ApiBootstrap): Promise<void> {
  state.unsubscribeEvents?.();
  state.client?.dispose();
  wipeOpenItem();
  showAlert(dom.wipeNotice, null);
  showAlert(dom.connectError, null);
  showAlert(dom.itemDenial, null);
  showAlert(dom.zoneDenial, null);

  const client = new ApiClient(bootstrap);
  const matrix = await client.getMatrix();
  const zoneView = await client.inspectZone(state.selectedZone);

  state.client = client;
  state.matrix = matrix;
  state.zoneView = zoneView;

  state.unsubscribeEvents = client.subscribeEvents(handleSseEvent, () => {
    // Stream closed or aborted; keep UI responsive on manual refresh.
  });

  dom.bearerTokenInput.value = "";
  dom.connectSection.hidden = true;
  dom.workspaceGrid.hidden = false;
  dom.refreshBtn.hidden = false;
  dom.clearSessionBtn.hidden = false;

  renderMatrix();
  renderRevokeTargets();
  renderZone();
  renderOpenItem();
  await refreshRecoveryStatus();
}

async function handlePublishPreview(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.publishError, null);
  showAlert(dom.publishSuccess, null);
  try {
    state.publishPreview = await client.previewPublish(buildPublishAudience());
    renderPublishPreview();
  } catch (err: unknown) {
    state.publishPreview = null;
    renderPublishPreview();
    showAlert(dom.publishError, formatError(err, "Failed to preview publish audience."));
  }
}

async function handlePublishConfirm(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.publishError, null);
  showAlert(dom.publishSuccess, null);
  try {
    const result = await client.publishItem(
      buildPublishAudience(),
      dom.publishPlaintext.value,
      dom.publishAck.checked,
    );
    dom.publishPlaintext.value = "";
    dom.publishRecipients.value = "";
    state.publishPreview = null;
    renderPublishPreview();
    showAlert(
      dom.publishSuccess,
      `Published ${result.objectId} (${result.audienceLabel}) at rev ${String(result.revision)}.`,
    );
    const zone = dom.publishZone.value;
    if (
      zone === "public-town" ||
      zone === "restricted-town" ||
      zone === "castle" ||
      zone === "keep"
    ) {
      state.selectedZone = zone;
    }
    await refreshAll();
  } catch (err: unknown) {
    showAlert(dom.publishError, formatError(err, "Failed to publish item."));
  }
}

async function handleRevokePreview(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.revokeError, null);
  showAlert(dom.revokeSuccess, null);
  const target = dom.revokeTarget.value.trim();
  const scope: RevocationScope =
    dom.revokeScope.value === "castleOnly" ? "castleOnly" : "account";
  try {
    state.revokePreview = await client.previewRevocation(target, scope);
    renderRevokePreview();
  } catch (err: unknown) {
    state.revokePreview = null;
    renderRevokePreview();
    showAlert(dom.revokeError, formatError(err, "Failed to preview revocation consequences."));
  }
}

async function handleRevokeConfirm(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.revokeError, null);
  showAlert(dom.revokeSuccess, null);
  const target = dom.revokeTarget.value.trim();
  const scope: RevocationScope =
    dom.revokeScope.value === "castleOnly" ? "castleOnly" : "account";
  try {
    const result = await client.revokeAccess(target, scope, dom.revokeAck.checked);
    state.revokePreview = null;
    renderRevokePreview();
    showAlert(
      dom.revokeSuccess,
      `Revoked ${result.targetAccount} (${result.scope}) at rev ${String(result.revision)}.`,
    );
    await refreshAll();
  } catch (err: unknown) {
    state.revokePreview = null;
    renderRevokePreview();
    showAlert(dom.revokeError, formatError(err, "Failed to revoke access."));
  }
}

async function handleIssueRecovery(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.recoveryError, null);
  showAlert(dom.recoverySuccess, null);
  try {
    const issued = await client.issueRecovery();
    state.issuedShares = issued.shares;
    state.recoveryStatus = issued.status;
    renderIssuedShares();
    renderRecoveryStatus();
    showAlert(
      dom.recoverySuccess,
      `Issued 5 shares for pending generation ${String(issued.generation)} (rev ${String(issued.revision)}).`,
    );
  } catch (err: unknown) {
    showAlert(dom.recoveryError, formatError(err, "Failed to issue replacement shares."));
  }
}

async function handleConfirmShare(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.recoveryError, null);
  showAlert(dom.recoverySuccess, null);
  try {
    const status = await client.confirmRecoveryShare(dom.recoveryConfirmInput.value.trim());
    dom.recoveryConfirmInput.value = "";
    state.recoveryStatus = status;
    renderRecoveryStatus();
  } catch (err: unknown) {
    showAlert(dom.recoveryError, formatError(err, "Failed to confirm share."));
  }
}

async function handleDrillRecovery(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.recoveryError, null);
  showAlert(dom.recoverySuccess, null);
  const shares = [
    dom.drillShare1.value.trim(),
    dom.drillShare2.value.trim(),
    dom.drillShare3.value.trim(),
  ].filter((s) => s.length > 0);
  try {
    const status = await client.drillRecovery(shares);
    state.recoveryStatus = status;
    renderRecoveryStatus();
    showAlert(dom.recoverySuccess, "3-of-5 recovery drill passed.");
  } catch (err: unknown) {
    showAlert(dom.recoveryError, formatError(err, "3-of-5 drill failed."));
  }
}

async function handleActivateRecovery(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.recoveryError, null);
  showAlert(dom.recoverySuccess, null);
  try {
    const status = await client.activateRecovery();
    state.recoveryStatus = status;
    clearIssuedShares();
    renderRecoveryStatus();
    showAlert(
      dom.recoverySuccess,
      `Activated recovery generation ${
        status.activeGeneration !== null ? String(status.activeGeneration) : "unknown"
      }.`,
    );
  } catch (err: unknown) {
    showAlert(dom.recoveryError, formatError(err, "Failed to activate replacement set."));
  }
}

async function handleCancelRecovery(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.recoveryError, null);
  showAlert(dom.recoverySuccess, null);
  try {
    const status = await client.cancelRecovery();
    state.recoveryStatus = status;
    clearIssuedShares();
    renderRecoveryStatus();
    showAlert(dom.recoverySuccess, "Cancelled pending replacement generation.");
  } catch (err: unknown) {
    showAlert(dom.recoveryError, formatError(err, "Failed to cancel pending generation."));
  }
}

async function handleUnlockQuorum(): Promise<void> {
  const client = state.client;
  if (!client) {
    return;
  }
  showAlert(dom.recoveryError, null);
  showAlert(dom.recoverySuccess, null);
  const shares = [
    dom.unlockShare1.value.trim(),
    dom.unlockShare2.value.trim(),
    dom.unlockShare3.value.trim(),
  ].filter((s) => s.length > 0);
  try {
    state.recoveryUnlock = await client.recoverQuorum(shares);
    renderRecoveryUnlock();
  } catch (err: unknown) {
    state.recoveryUnlock = null;
    renderRecoveryUnlock();
    showAlert(dom.recoveryError, formatError(err, "Failed to unlock recovery quorum."));
  }
}

function bindEvents(): void {
  dom.connectForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const apiBaseUrl = dom.apiBaseUrlInput.value;
    const bearerToken = dom.bearerTokenInput.value;
    void connectWithBootstrap({ apiBaseUrl, bearerToken }).catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : "Failed to connect to keytog-api.";
      showAlert(dom.connectError, msg);
    });
  });

  dom.refreshBtn.addEventListener("click", () => {
    void refreshAll();
  });

  dom.clearSessionBtn.addEventListener("click", () => {
    void handleClearSession();
  });

  dom.closeItemBtn.addEventListener("click", () => {
    wipeOpenItem("Item view closed and plaintext wiped.");
  });

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && state.openItem !== null) {
      wipeOpenItem("Item view closed and plaintext wiped.");
    }
  });

  const zoneButtons = document.querySelectorAll<HTMLButtonElement>("[data-zone-btn]");
  for (const btn of zoneButtons) {
    const zone = btn.dataset["zoneBtn"] as ZoneSlug | undefined;
    if (zone) {
      btn.addEventListener("click", () => {
        void handleInspectZone(zone);
      });
    }
  }

  dom.lookupForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const itemId = dom.lookupItemIdInput.value.trim();
    if (!itemId) {
      return;
    }
    void handleOpenItem(itemId, state.selectedZone === "public-town");
  });

  dom.publishZone.addEventListener("change", () => {
    state.publishPreview = null;
    renderPublishPreview();
  });

  dom.publishRecipients.addEventListener("input", () => {
    state.publishPreview = null;
    renderPublishPreview();
  });

  dom.publishAck.addEventListener("change", () => {
    dom.publishConfirmBtn.disabled = !dom.publishAck.checked;
  });

  dom.publishPreviewBtn.addEventListener("click", () => {
    void handlePublishPreview();
  });

  dom.publishConfirmBtn.addEventListener("click", () => {
    void handlePublishConfirm();
  });

  dom.revokeTarget.addEventListener("change", () => {
    state.revokePreview = null;
    renderRevokePreview();
  });

  dom.revokeScope.addEventListener("change", () => {
    state.revokePreview = null;
    renderRevokePreview();
  });

  dom.revokeAck.addEventListener("change", () => {
    dom.revokeConfirmBtn.disabled = !dom.revokeAck.checked;
  });

  dom.revokePreviewBtn.addEventListener("click", () => {
    void handleRevokePreview();
  });

  dom.revokeConfirmBtn.addEventListener("click", () => {
    void handleRevokeConfirm();
  });

  dom.recoveryIssueBtn.addEventListener("click", () => {
    void handleIssueRecovery();
  });

  dom.recoveryClearSharesBtn.addEventListener("click", () => {
    clearIssuedShares();
  });

  dom.recoveryConfirmBtn.addEventListener("click", () => {
    void handleConfirmShare();
  });

  dom.recoveryFillDrillBtn.addEventListener("click", () => {
    const s0 = state.issuedShares[0];
    const s1 = state.issuedShares[1];
    const s2 = state.issuedShares[2];
    if (s0 !== undefined && s1 !== undefined && s2 !== undefined) {
      dom.drillShare1.value = s0;
      dom.drillShare2.value = s1;
      dom.drillShare3.value = s2;
    }
  });

  dom.recoveryDrillBtn.addEventListener("click", () => {
    void handleDrillRecovery();
  });

  dom.recoveryActivateBtn.addEventListener("click", () => {
    void handleActivateRecovery();
  });

  dom.recoveryCancelBtn.addEventListener("click", () => {
    void handleCancelRecovery();
  });

  dom.recoveryUnlockBtn.addEventListener("click", () => {
    void handleUnlockQuorum();
  });
}

async function init(): Promise<void> {
  bindEvents();
  const tauri = (window as WindowWithTauri).__TAURI_INTERNALS__;
  if (tauri?.invoke) {
    try {
      const bootstrap = await tauri.invoke<ApiBootstrap>("get_api_bootstrap");
      await connectWithBootstrap(bootstrap);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Tauri bootstrap failed.";
      showAlert(dom.connectError, msg);
    }
  }
}

void init();
