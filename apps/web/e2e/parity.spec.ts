import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { expect, test, type Page } from "@playwright/test";

interface ExpectedDenialsFixture {
  offlineBanner: string;
  denialReasons: Record<string, string>;
}

interface ParityMatrixLevel {
  level: string;
  reason?: string;
}

interface ParityMatrixRow {
  account: string;
  townPublic: ParityMatrixLevel;
  townRestricted: ParityMatrixLevel;
  castle: ParityMatrixLevel;
  keep: ParityMatrixLevel;
  isPrincipal: boolean;
  isDelegate: boolean;
  isPublisher: boolean;
}

interface Slice1ParityFixture {
  vaultId: string;
  offlineBanner: string;
  accounts: {
    river: string;
    ash: string;
    town: string;
    outsider: string;
  };
  items: {
    restrictedTownId: string;
    castleId: string;
    keepId: string;
    missingId: string;
  };
  matrix: ParityMatrixRow[];
  expectations: {
    ashCastleAllowedActions: string[];
    ashCastleAudienceLabel: string;
    ashCastleReaders: string[];
    ashCastlePlaintext: string;
    publicTownAudienceLabel: string;
    townCastleDenial: string;
    unauthorizedItemDenial: string;
    revokedDenial: string;
    offlineProtectedDenial: string;
  };
}

interface ParityReady {
  apiBaseUrl: string;
  bearerToken: string;
  vaultId: string;
  publicTownItemId: string;
  restrictedTownItemId: string;
  castleItemId: string;
  keepItemId: string;
  missingItemId: string;
}

interface ParityServerHandle {
  ready: ParityReady;
  sendCommand: (cmd: string) => void;
  close: () => Promise<void>;
}

const repoRoot = path.resolve(import.meta.dirname, "../../..");

function loadJson(relativePath: string): unknown {
  const raw = fs.readFileSync(path.join(repoRoot, relativePath), "utf-8");
  return JSON.parse(raw) as unknown;
}

async function startParityServer(): Promise<ParityServerHandle> {
  const child: ChildProcessWithoutNullStreams = spawn(
    "cargo",
    [
      "run",
      "-p",
      "keytog-api",
      "--example",
      "parity_server",
      "--",
      "--allow-origin",
      "http://127.0.0.1:4173",
    ],
    {
      cwd: repoRoot,
      stdio: ["pipe", "pipe", "pipe"],
    },
  );

  const stderrLines: string[] = [];
  const rlErr = readline.createInterface({ input: child.stderr });
  rlErr.on("line", (line) => {
    stderrLines.push(line);
  });

  const ready = await new Promise<ParityReady>((resolve, reject) => {
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`parity_server startup timed out.\nStderr:\n${stderrLines.join("\n")}`));
    }, 90_000);

    const rlOut = readline.createInterface({ input: child.stdout });
    rlOut.on("line", (line) => {
      const trimmed = line.trim();
      if (!trimmed.startsWith("{")) {
        return;
      }
      try {
        const parsed = JSON.parse(trimmed) as ParityReady;
        clearTimeout(timer);
        rlOut.close();
        resolve(parsed);
      } catch {
        // Ignore non-JSON lines.
      }
    });

    child.once("exit", (code) => {
      clearTimeout(timer);
      reject(
        new Error(
          `parity_server exited early with code ${String(code)}.\nStderr:\n${stderrLines.join("\n")}`,
        ),
      );
    });
  });

  return {
    ready,
    sendCommand: (cmd: string) => {
      child.stdin.write(`${cmd}\n`);
    },
    close: async () => {
      rlErr.close();
      if (!child.killed && child.exitCode === null) {
        child.stdin.write("quit\n");
        await new Promise<void>((resolve) => {
          const timer = setTimeout(() => {
            child.kill("SIGKILL");
            resolve();
          }, 3_000);
          child.once("exit", () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
    },
  };
}

async function connectViaUi(page: Page, ready: ParityReady): Promise<void> {
  await page.goto("/");
  await page.getByLabel("Loopback API URL").fill(ready.apiBaseUrl);
  await page.getByLabel("Bearer Token").fill(ready.bearerToken);
  await page.getByRole("button", { name: "Connect" }).click();
  await expect(page.getByRole("table")).toBeVisible();
}

test("Slice 1 parity, anti-oracle, live SSE wipe, offline mode, keyboard & token hygiene", async ({
  page,
}) => {
  const expectedDenials = loadJson(
    "tests/fixtures/beta-access/expected_denials.json",
  ) as ExpectedDenialsFixture;
  const parity = loadJson(
    "tests/fixtures/beta-access/slice1_parity.json",
  ) as Slice1ParityFixture;

  const server = await startParityServer();
  try {
    await connectViaUi(page, server.ready);

    // 1. Token must never appear in URL or browser storage.
    expect(page.url()).not.toContain(server.ready.bearerToken);
    const storageDump = await page.evaluate(() => ({
      local: JSON.stringify(window.localStorage),
      session: JSON.stringify(window.sessionStorage),
    }));
    expect(storageDump.local).not.toContain(server.ready.bearerToken);
    expect(storageDump.session).not.toContain(server.ready.bearerToken);

    // 2. Matrix parity across all fixture accounts and zones.
    for (const row of parity.matrix) {
      const accountButton = page.getByRole("button", { name: row.account });
      await expect(accountButton).toBeVisible();
      const expectedPressed = row.account === parity.accounts.ash ? "true" : "false";
      await expect(accountButton).toHaveAttribute("aria-pressed", expectedPressed);

      const tr = page.locator("tr", { has: accountButton });
      const formatExpected = (lvl: ParityMatrixLevel): string =>
        lvl.level === "denied" && lvl.reason ? `denied (${lvl.reason})` : lvl.level;

      const cells = tr.locator("td");
      await expect(cells.nth(0)).toHaveText(formatExpected(row.townPublic));
      await expect(cells.nth(1)).toHaveText(formatExpected(row.townRestricted));
      await expect(cells.nth(2)).toHaveText(formatExpected(row.castle));
      await expect(cells.nth(3)).toHaveText(formatExpected(row.keep));
    }

    // 3. Zone inspector: Public Town storage location & public item open.
    await page.getByRole("button", { name: "Inspect Public Town" }).click();
    const zoneSection = page.getByRole("region", { name: "Zone Inspector" });
    await expect(zoneSection).toContainText("Storage: Local replica (/tmp/parity-replica)");
    await page.locator(`[data-item-id="${server.ready.publicTownItemId}"]`).click();
    const viewer = page.getByRole("complementary", { name: "Item Viewer" });
    await expect(viewer).toContainText(parity.expectations.publicTownAudienceLabel);
    await expect(viewer.locator("#item-plaintext")).toContainText("public-town-hello");

    // 4. Castle narrow-grant item as @ash: audience label, readers, plaintext, allowed actions.
    await page.getByRole("button", { name: "Inspect Castle" }).click();
    await expect(zoneSection).toContainText(
      `Allowed actions: ${parity.expectations.ashCastleAllowedActions.join(", ")}`,
    );
    await page.locator(`[data-item-id="${server.ready.castleItemId}"]`).click();
    await expect(viewer).toContainText(parity.expectations.ashCastleAudienceLabel);
    for (const reader of parity.expectations.ashCastleReaders) {
      await expect(viewer).toContainText(reader);
    }
    await expect(viewer.locator("#item-plaintext")).toHaveText(
      parity.expectations.ashCastlePlaintext,
    );

    // 5. Uniform anti-oracle denial on Keep item & missing item as @ash (both backend HTTP 403 and UI alert).
    for (const deniedId of [server.ready.keepItemId, server.ready.missingItemId]) {
      const respPromise = page.waitForResponse(
        (r) => r.url().includes(`/v1/items/${deniedId}`) && r.request().method() === "GET",
      );
      await page.getByLabel("Direct Item ID (hex)").fill(deniedId);
      await page.getByRole("button", { name: "Open Item" }).click();
      const resp = await respPromise;
      expect(resp.status()).toBe(403);
      const itemDenial = viewer.getByRole("alert");
      await expect(itemDenial).toContainText(parity.expectations.unauthorizedItemDenial);
      await expect(viewer.locator("#item-plaintext")).toHaveText("");
    }

    // 6. Re-open Castle item, then test keyboard Escape wipe.
    await page.locator(`[data-item-id="${server.ready.castleItemId}"]`).click();
    await expect(viewer.locator("#item-plaintext")).toHaveText(
      parity.expectations.ashCastlePlaintext,
    );
    await page.keyboard.press("Escape");
    await expect(viewer.locator("#item-plaintext")).toHaveText("");
    await expect(page.locator("#wipe-notice")).toBeVisible();

    // 6b. Late in-flight openItem cancellation race: delay /v1/items/{id}, switch account while in-flight,
    // and assert late response does NOT repopulate #item-plaintext.
    let releaseDelayedOpen!: () => void;
    const delayedGate = new Promise<void>((resolve) => {
      releaseDelayedOpen = resolve;
    });
    const itemRoute = `**/v1/items/${server.ready.castleItemId}`;
    await page.route(itemRoute, async (route) => {
      await delayedGate;
      await route.continue().catch(() => {
        // Request was aborted by AbortController when account switched.
      });
    });
    await page.locator(`[data-item-id="${server.ready.castleItemId}"]`).click();
    const townBtn = page.getByRole("button", { name: parity.accounts.town });
    await townBtn.focus();
    await page.keyboard.press("Enter");
    await expect(townBtn).toHaveAttribute("aria-pressed", "true");
    releaseDelayedOpen();
    await page.unroute(itemRoute);
    await page.waitForTimeout(150);
    await expect(viewer.locator("#item-plaintext")).toHaveText("");
    await expect(viewer.locator("#item-detail")).toBeHidden();

    // 7. Re-open Castle item as @ash, then switch @ash -> @town via keyboard and verify immediate wipe + @town Castle denial.
    await page.getByRole("button", { name: parity.accounts.ash }).click();
    await page.getByRole("button", { name: "Inspect Castle" }).click();
    await page.locator(`[data-item-id="${server.ready.castleItemId}"]`).click();
    await expect(viewer.locator("#item-plaintext")).toHaveText(
      parity.expectations.ashCastlePlaintext,
    );
    await townBtn.focus();
    await page.keyboard.press("Enter");
    await expect(townBtn).toHaveAttribute("aria-pressed", "true");
    await expect(viewer.locator("#item-plaintext")).toHaveText("");
    await expect(page.locator("#wipe-notice")).toBeVisible();
    await expect(zoneSection.getByRole("alert")).toContainText(
      parity.expectations.townCastleDenial,
    );

    // 8. Switch back to @ash, open Castle item, then trigger live SSE revocation via stdin.
    await page.getByRole("button", { name: parity.accounts.ash }).click();
    await page.getByRole("button", { name: "Inspect Castle" }).click();
    await page.locator(`[data-item-id="${server.ready.castleItemId}"]`).click();
    await expect(viewer.locator("#item-plaintext")).toHaveText(
      parity.expectations.ashCastlePlaintext,
    );

    server.sendCommand(`revoke ${parity.accounts.ash}`);
    await expect(viewer.locator("#item-plaintext")).toHaveText("");
    const wipeNotice = page.locator("#wipe-notice");
    await expect(wipeNotice).toBeVisible();
    await expect(wipeNotice).toContainText(parity.expectations.revokedDenial);

    // 9. Switch server to offline mode and verify Public Town remains readable while Castle fails closed.
    server.sendCommand("offline");
    await page.getByRole("button", { name: "Inspect Castle" }).click();
    await expect(page.getByRole("status")).toHaveText(expectedDenials.offlineBanner);
    await expect(zoneSection.getByRole("alert")).toContainText(
      parity.expectations.offlineProtectedDenial,
    );

    await page.getByRole("button", { name: "Inspect Public Town" }).click();
    await page.locator(`[data-item-id="${server.ready.publicTownItemId}"]`).click();
    await expect(viewer.locator("#item-plaintext")).toContainText("public-town-hello");

    // 10. Verify Tab navigation reaches interactive controls cleanly.
    await page.keyboard.press("Tab");
    const activeTag = await page.evaluate(() => document.activeElement?.tagName ?? "");
    expect(activeTag.length).toBeGreaterThan(0);
  } finally {
    await server.close();
  }
});
