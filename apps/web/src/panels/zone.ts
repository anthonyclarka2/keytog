import {
  formatStorageLocation,
  type DenialReason,
  type ItemDetailView,
  type ZoneSlug,
  type ZoneView,
} from "../types";

export interface OpenItemState {
  detail: ItemDetailView;
  plaintext: string;
}

export interface ZonePanelDom {
  zoneMeta: HTMLDivElement;
  zoneDenial: HTMLDivElement;
  zoneItems: HTMLUListElement;
  closeItemBtn: HTMLButtonElement;
  itemEmpty: HTMLDivElement;
  itemDetail: HTMLDivElement;
  itemId: HTMLElement;
  itemZone: HTMLElement;
  itemRevision: HTMLElement;
  itemAudience: HTMLElement;
  itemReadersLabel: HTMLElement;
  itemReaders: HTMLElement;
  itemPlaintext: HTMLPreElement;
}

export function renderOpenItemPanel(dom: ZonePanelDom, openItem: OpenItemState | null): void {
  if (openItem === null) {
    dom.itemDetail.hidden = true;
    dom.closeItemBtn.hidden = true;
    dom.itemEmpty.hidden = false;
    return;
  }
  const { detail, plaintext } = openItem;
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

export function renderZonePanel(
  dom: ZonePanelDom,
  zone: ZoneView | null,
  selectedZone: ZoneSlug,
  updateOfflineBanner: (reachable: boolean, banner: string | null) => void,
  showAlert: (el: HTMLElement, message: string | null) => void,
  formatDenial: (reason: DenialReason) => string,
  onOpenItem: (id: string, isPublicTown: boolean) => void,
): void {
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
      onOpenItem(item.objectId, selectedZone === "public-town");
    });

    li.appendChild(btn);
    dom.zoneItems.appendChild(li);
  }
}
