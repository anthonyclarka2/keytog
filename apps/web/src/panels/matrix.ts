import {
  DENIAL_EXPLANATIONS,
  type AccountMatrixView,
  type ZoneAccessLevel,
} from "../types";

export interface MatrixPanelDom {
  sessionSummary: HTMLDivElement;
  vaultMeta: HTMLDivElement;
  matrixTbody: HTMLTableSectionElement;
}

export function renderLevelCell(level: ZoneAccessLevel): HTMLTableCellElement {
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

export function renderMatrixPanel(
  dom: MatrixPanelDom,
  matrix: AccountMatrixView | null,
  updateOfflineBanner: (reachable: boolean, banner: string | null) => void,
  onSelectAccount: (account: string) => void,
): void {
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
      onSelectAccount(row.account);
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
