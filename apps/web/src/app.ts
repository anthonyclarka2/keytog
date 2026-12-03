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
}

const state: AppState = {
  client: null,
  unsubscribeEvents: null,
  matrix: null,
  selectedZone: "public-town",
  zoneView: null,
  openItem: null,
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
};

function formatDenial(reason: DenialReason): string {
  return `${reason}: ${DENIAL_EXPLANATIONS[reason]}`;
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
    renderZone();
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
  renderZone();
  renderOpenItem();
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
