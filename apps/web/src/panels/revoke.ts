import type { AccountMatrixView, RevocationPreviewView } from "../types";

export interface RevokePanelDom {
  revokeTarget: HTMLSelectElement;
  revokePreviewPanel: HTMLDivElement;
  revokePreviewHeadline: HTMLElement;
  revokePreviewZones: HTMLDivElement;
  revokePreviewConsequences: HTMLUListElement;
  revokeAck: HTMLInputElement;
  revokeConfirmBtn: HTMLButtonElement;
}

export function renderRevokeTargetsPanel(
  dom: RevokePanelDom,
  matrix: AccountMatrixView | null,
): void {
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

export function renderRevokePreviewPanel(
  dom: RevokePanelDom,
  preview: RevocationPreviewView | null,
): void {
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
