import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { expect, test, type Page } from "@playwright/test";

interface Slice1ParityFixture {
  accounts: {
    river: string;
    ash: string;
    town: string;
    outsider: string;
  };
}

interface Slice2MutationsFixture {
  version: number;
  revocationHeadline: string;
  publicTownWarning: string;
  castleNarrowAudienceLabel: string;
  castleNarrowPlaintext: string;
  nonPrincipalDenial: string;
  insufficientSharesDenial: string;
  requiredConfirmations: number;
  requiredRecoveryThreshold: number;
  cleanDeviceWarning: string;
}

interface ParityReady {
  apiBaseUrl: string;
  bearerToken: string;
  vaultId: string;
}

interface ParityServerHandle {
  ready: ParityReady;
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

test("Slice 2 mutations, D3 revocation consequences, 5-confirmation + 3-of-5 recovery, keyboard & hygiene", async ({
  page,
}) => {
  const parity = loadJson(
    "tests/fixtures/beta-access/slice1_parity.json",
  ) as Slice1ParityFixture;
  const slice2 = loadJson(
    "tests/fixtures/beta-access/slice2_mutations.json",
  ) as Slice2MutationsFixture;

  const server = await startParityServer();
  const issuedShares: string[] = [];
  try {
    await connectViaUi(page, server.ready);

    // 1. Switch to principal @river, check Public Town warning, then preview & publish a Castle narrow-grant item ([river, ash]) via keyboard.
    await page.getByRole("button", { name: parity.accounts.river }).click();
    await expect(page.getByRole("button", { name: parity.accounts.river })).toHaveAttribute(
      "aria-pressed",
      "true",
    );

    const publishSection = page.getByRole("region", { name: "Publish & Share" });
    await publishSection.getByLabel("Publish Zone").selectOption("public-town");
    await publishSection.getByRole("button", { name: "Preview Audience" }).focus();
    await page.keyboard.press("Enter");
    await expect(publishSection.locator("#publish-preview-warnings")).toContainText(
      slice2.publicTownWarning,
    );

    await publishSection.getByLabel("Publish Zone").selectOption("castle");
    await publishSection
      .getByLabel("Castle Narrow Recipients (optional comma-separated DIDs)")
      .fill(`${parity.accounts.river}, ${parity.accounts.ash}`);
    await publishSection.getByLabel("Plaintext Payload").fill(slice2.castleNarrowPlaintext);

    await publishSection.getByRole("button", { name: "Preview Audience" }).focus();
    await page.keyboard.press("Enter");
    await expect(publishSection.locator("#publish-preview-audience")).toHaveText(
      slice2.castleNarrowAudienceLabel,
    );
    await expect(publishSection.locator("#publish-preview-recipients")).toContainText(
      parity.accounts.river,
    );
    await expect(publishSection.locator("#publish-preview-recipients")).toContainText(
      parity.accounts.ash,
    );
    await expect(publishSection.locator("#publish-preview-warnings")).toContainText(
      "verify context before writing.",
    );

    // Backend 400 precondition check alongside disabled UI confirm button.
    const publishConfirmBtn = publishSection.getByRole("button", {
      name: "Confirm & Publish",
    });
    await expect(publishConfirmBtn).toBeDisabled();
    const unackedPubResp = await page.request.post(`${server.ready.apiBaseUrl}/v1/publish`, {
      headers: { Authorization: `Bearer ${server.ready.bearerToken}` },
      data: {
        audience: { kind: "castle" },
        plaintextBase64: Buffer.from("unacked").toString("base64"),
        acknowledgedPreview: false,
      },
    });
    expect(unackedPubResp.status()).toBe(400);

    const publishAck = publishSection.getByLabel("I reviewed the audience and storage location");
    await publishAck.focus();
    await page.keyboard.press("Space");
    await expect(publishConfirmBtn).toBeEnabled();
    await publishConfirmBtn.focus();
    await page.keyboard.press("Enter");

    await expect(publishSection.getByLabel("Plaintext Payload")).toHaveValue("");
    await expect(publishSection.locator("#publish-preview-panel")).toBeHidden();
    await expect(publishSection.locator("#publish-success")).toBeVisible();

    const successText = await publishSection.locator("#publish-success").innerText();
    const publishedIdMatch = /Published\s+([0-9a-f]{32})\b/.exec(successText);
    expect(publishedIdMatch).not.toBeNull();
    const publishedId = publishedIdMatch?.[1] ?? "";
    expect(publishedId.length).toBe(32);

    // Open the newly published item and verify plaintext.
    await page.locator(`[data-item-id="${publishedId}"]`).click();
    const viewer = page.getByRole("complementary", { name: "Item Viewer" });
    await expect(viewer).toContainText(slice2.castleNarrowAudienceLabel);
    await expect(viewer.locator("#item-plaintext")).toHaveText(slice2.castleNarrowPlaintext);

    // 2. Non-principal @ash is denied revocation & recovery issuance (both backend HTTP 403 and UI alerts).
    await page.getByRole("button", { name: parity.accounts.ash }).click();
    const revokeSection = page.getByRole("region", { name: "Revocation" });
    await revokeSection.getByLabel("Target Account").selectOption(parity.accounts.town);
    const revokePreviewDeniedResp = page.waitForResponse(
      (r) => r.url().endsWith("/v1/revoke/preview") && r.request().method() === "POST",
    );
    await revokeSection.getByRole("button", { name: "Preview Consequences" }).click();
    expect((await revokePreviewDeniedResp).status()).toBe(403);
    await expect(revokeSection.getByRole("alert")).toContainText(slice2.nonPrincipalDenial);

    const recoverySection = page.getByRole("region", {
      name: "Recovery & Replacement Ceremony",
    });
    const issueDeniedResp = page.waitForResponse(
      (r) => r.url().endsWith("/v1/recovery/issue") && r.request().method() === "POST",
    );
    await recoverySection.getByRole("button", { name: "Issue 5 Shares" }).click();
    expect((await issueDeniedResp).status()).toBe(403);
    await expect(recoverySection.getByRole("alert")).toContainText(slice2.nonPrincipalDenial);

    // 3. @river previews castleOnly revocation of @ash, verifies Town remains while Castle is denied,
    // then performs full account revocation via keyboard.
    await page.getByRole("button", { name: parity.accounts.river }).click();
    await expect(page.getByRole("button", { name: parity.accounts.river })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    await revokeSection.getByLabel("Target Account").selectOption(parity.accounts.ash);
    await revokeSection.getByLabel("Revocation Scope").selectOption("castleOnly");
    await revokeSection.getByRole("button", { name: "Preview Consequences" }).focus();
    await page.keyboard.press("Enter");

    const revokeAlert = revokeSection.getByRole("alert");
    await expect(revokeAlert).toContainText(slice2.revocationHeadline);
    await expect(revokeAlert).toContainText("does not erase");

    const revokeConfirmBtn = revokeSection.getByRole("button", {
      name: "Confirm Revocation",
    });
    await expect(revokeConfirmBtn).toBeDisabled();
    const unackedRevokeResp = await page.request.post(`${server.ready.apiBaseUrl}/v1/revoke`, {
      headers: { Authorization: `Bearer ${server.ready.bearerToken}` },
      data: {
        targetAccount: parity.accounts.ash,
        scope: "castleOnly",
        acknowledgedConsequences: false,
      },
    });
    expect(unackedRevokeResp.status()).toBe(400);

    const revokeAck = revokeSection.getByLabel(
      "I understand revocation stops future access and does not erase historical copies",
    );
    await revokeAck.focus();
    await page.keyboard.press("Space");
    await expect(revokeConfirmBtn).toBeEnabled();
    await revokeConfirmBtn.focus();
    await page.keyboard.press("Enter");

    await expect(revokeSection.locator("#revoke-success")).toContainText("castleOnly");
    const ashRow = page.locator("tr", {
      has: page.getByRole("button", { name: parity.accounts.ash }),
    });
    await expect(ashRow).toBeVisible();
    await expect(ashRow.locator("td").nth(1)).toHaveText("admitted");
    await expect(ashRow.locator("td").nth(2)).toContainText("denied (missingCastleKey)");

    // Full account revocation of @ash.
    await revokeSection.getByLabel("Target Account").selectOption(parity.accounts.ash);
    await revokeSection.getByLabel("Revocation Scope").selectOption("account");
    await revokeSection.getByRole("button", { name: "Preview Consequences" }).focus();
    await page.keyboard.press("Enter");
    await expect(revokeSection.locator("#revoke-preview-panel")).toBeVisible();
    await revokeAck.focus();
    await page.keyboard.press("Space");
    await expect(revokeConfirmBtn).toBeEnabled();
    await revokeConfirmBtn.focus();
    await page.keyboard.press("Enter");

    await expect(revokeSection.locator("#revoke-success")).toBeVisible();
    await expect(page.getByRole("button", { name: parity.accounts.ash })).toHaveCount(0);

    // 4. @river completes the 5-confirmation + 3-of-5 drill replacement ceremony via keyboard, then 3-of-5 recovery.
    await recoverySection.getByRole("button", { name: "Issue 5 Shares" }).focus();
    await page.keyboard.press("Enter");
    const shareItems = recoverySection.locator("#recovery-issued-list li");
    await expect(shareItems).toHaveCount(slice2.requiredConfirmations);

    for (let i = 0; i < slice2.requiredConfirmations; i += 1) {
      const shareText = (await shareItems.nth(i).innerText()).trim();
      issuedShares.push(shareText);
      await recoverySection.getByLabel("Share to Confirm").fill(shareText);
      await recoverySection.getByRole("button", { name: "Confirm Share" }).click();
      await expect(recoverySection.locator("#recovery-status-summary")).toContainText(
        `confirmed ${String(i + 1)} / ${String(slice2.requiredConfirmations)}`,
      );
    }

    await recoverySection.getByRole("button", { name: "Fill 3 from Memory" }).click();
    await recoverySection.getByRole("button", { name: "Run 3-of-5 Drill" }).click();
    await expect(recoverySection.locator("#recovery-status-summary")).toContainText(
      "3-of-5 drill passed: yes",
    );
    await expect(recoverySection.locator("#recovery-status-summary")).toContainText(
      "Can activate: yes",
    );

    await recoverySection.getByRole("button", { name: "Activate Replacement Set" }).click();
    await expect(recoverySection.locator("#recovery-status-summary")).toContainText(
      "Active generation: 1",
    );
    await expect(recoverySection.locator("#recovery-issued-box")).toBeHidden();

    // Distinct 3-of-5 account-free recovery: 2 shares -> insufficientRecoveryShares, 3 shares -> unlock + E10 warning.
    await recoverySection.getByLabel("Recovery Share 1").fill(issuedShares[0] ?? "");
    await recoverySection.getByLabel("Recovery Share 2").fill(issuedShares[1] ?? "");
    await recoverySection.getByLabel("Recovery Share 3").fill("");
    await recoverySection
      .getByRole("button", { name: "Verify & Unlock Recovery Quorum" })
      .click();
    await expect(recoverySection.getByRole("alert")).toContainText(
      slice2.insufficientSharesDenial,
    );

    await recoverySection.getByLabel("Recovery Share 3").fill(issuedShares[2] ?? "");
    await recoverySection
      .getByRole("button", { name: "Verify & Unlock Recovery Quorum" })
      .click();
    await expect(recoverySection.locator("#recovery-unlocked-identity")).toContainText("did:key:");
    await expect(recoverySection.locator("#recovery-unlocked-warning")).toHaveText(
      slice2.cleanDeviceWarning,
    );

    // 5. Keyboard-only navigation & zero token/share leakage in URL or browser storage.
    await page.keyboard.press("Tab");
    const activeTag = await page.evaluate(() => document.activeElement?.tagName ?? "");
    expect(activeTag.length).toBeGreaterThan(0);

    expect(page.url()).not.toContain(server.ready.bearerToken);
    const storageDump = await page.evaluate(() => ({
      local: JSON.stringify(window.localStorage),
      session: JSON.stringify(window.sessionStorage),
    }));
    expect(storageDump.local).not.toContain(server.ready.bearerToken);
    expect(storageDump.session).not.toContain(server.ready.bearerToken);
    for (const share of issuedShares) {
      expect(page.url()).not.toContain(share);
      expect(storageDump.local).not.toContain(share);
      expect(storageDump.session).not.toContain(share);
    }

    // Stale-preview 409 check: preview a publish, advance revision via API, then confirm stale binding fails 409.
    await page.getByLabel("Publish Zone").selectOption("castle");
    await page.getByLabel("Plaintext Payload").fill("stale preview check");
    await page.getByRole("button", { name: "Preview Audience" }).click();
    await expect(page.locator("#publish-preview-panel")).toBeVisible();
    await page.getByLabel("I reviewed the audience and storage location").check();

    const previewResp = await page.evaluate(
      async ({ baseUrl, token }: { baseUrl: string; token: string }) => {
        const p = await fetch(`${baseUrl}/v1/publish/preview`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({ audience: { kind: "castle" } }),
        });
        const preview = (await p.json()) as { binding: unknown };
        // Advance authority revision via an independent publish before the stale commit.
        await fetch(`${baseUrl}/v1/publish`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            audience: { kind: "castle" },
            plaintextBase64: btoa("advancing revision"),
            acknowledgedPreview: true,
            expectedBinding: preview.binding,
          }),
        });
        // Now replay the stale preview binding -> must fail closed with 409.
        const stale = await fetch(`${baseUrl}/v1/publish`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
          body: JSON.stringify({
            audience: { kind: "castle" },
            plaintextBase64: btoa("stale commit"),
            acknowledgedPreview: true,
            expectedBinding: preview.binding,
          }),
        });
        return { status: stale.status, body: await stale.text() };
      },
      { baseUrl: server.ready.apiBaseUrl, token: server.ready.bearerToken },
    );
    expect(previewResp.status).toBe(409);
    expect(previewResp.body).toContain("stale_preview");
  } finally {
    await server.close();
  }
});
