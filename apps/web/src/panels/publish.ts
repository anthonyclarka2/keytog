import {
  formatStorageLocation,
  type PublishAudience,
  type PublishPreviewView,
} from "../types";

export interface PublishPanelDom {
  publishZone: HTMLSelectElement;
  publishRecipients: HTMLInputElement;
  publishPreviewPanel: HTMLDivElement;
  publishPreviewAudience: HTMLElement;
  publishPreviewStorage: HTMLElement;
  publishPreviewRecipients: HTMLElement;
  publishPreviewWarnings: HTMLUListElement;
  publishAck: HTMLInputElement;
  publishConfirmBtn: HTMLButtonElement;
}

export function buildPublishAudienceFromDom(dom: PublishPanelDom): PublishAudience {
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

export function renderPublishPreviewPanel(
  dom: PublishPanelDom,
  preview: PublishPreviewView | null,
): void {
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
