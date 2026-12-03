import type { RecoveryCeremonyView, RecoveryUnlockView } from "../types";

export interface RecoveryPanelDom {
  recoveryStatusSummary: HTMLDivElement;
  recoveryWarnings: HTMLUListElement;
  recoveryIssuedBox: HTMLDivElement;
  recoveryIssuedList: HTMLOListElement;
  recoveryFillDrillBtn: HTMLButtonElement;
  recoveryUnlockResult: HTMLDivElement;
  recoveryUnlockedIdentity: HTMLElement;
  recoveryUnlockedVault: HTMLElement;
  recoveryUnlockedRevision: HTMLElement;
  recoveryUnlockedWarning: HTMLDivElement;
}

export function renderIssuedSharesPanel(dom: RecoveryPanelDom, issuedShares: string[]): void {
  dom.recoveryIssuedList.innerHTML = "";
  if (issuedShares.length === 0) {
    dom.recoveryIssuedBox.hidden = true;
    dom.recoveryFillDrillBtn.disabled = true;
    return;
  }
  for (const share of issuedShares) {
    const li = document.createElement("li");
    li.textContent = share;
    dom.recoveryIssuedList.appendChild(li);
  }
  dom.recoveryIssuedBox.hidden = false;
  dom.recoveryFillDrillBtn.disabled = issuedShares.length < 3;
}

export function renderRecoveryStatusPanel(
  dom: RecoveryPanelDom,
  status: RecoveryCeremonyView | null,
): void {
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

export function renderRecoveryUnlockPanel(
  dom: RecoveryPanelDom,
  unlock: RecoveryUnlockView | null,
): void {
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
