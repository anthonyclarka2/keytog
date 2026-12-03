import {
  isDenialReason,
  type AccountMatrixView,
  type ApiBootstrap,
  type ApiItemResponse,
  type AppEvent,
  type DenialReason,
  type IssuedRecoveryView,
  type PublishAudience,
  type PublishPreviewView,
  type PublishResultView,
  type RecoveryCeremonyView,
  type RecoveryUnlockView,
  type RevocationPreviewView,
  type RevocationScope,
  type RevokeResultView,
  type ZoneSlug,
  type ZoneView,
} from "./types";

export class ApiDenialError extends Error {
  readonly denial: DenialReason;
  readonly status: number;

  constructor(denial: DenialReason, status: number) {
    super(`API denial: ${denial}`);
    this.name = "ApiDenialError";
    this.denial = denial;
    this.status = status;
  }
}

export class ApiHttpError extends Error {
  readonly status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ApiHttpError";
    this.status = status;
  }
}

export function assertLoopbackBaseUrl(rawUrl: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("API base URL must be a valid loopback http:// URL.");
  }
  if (parsed.protocol !== "http:") {
    throw new Error("API base URL must use http:// on loopback.");
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== "127.0.0.1" && host !== "localhost" && host !== "[::1]" && host !== "::1") {
    throw new Error(`Refusing non-loopback API host: ${parsed.hostname}`);
  }
  if (parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("API base URL must not contain credentials, query parameters, or fragments.");
  }
  return parsed.origin;
}

export function decodeBase64Utf8(encoded: string): string {
  const binary = atob(encoded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

export function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

interface DenialPayload {
  denial?: unknown;
  error?: unknown;
  message?: unknown;
}

export class ApiClient {
  readonly baseUrl: string;
  #bearerToken: string;

  constructor(bootstrap: ApiBootstrap) {
    this.baseUrl = assertLoopbackBaseUrl(bootstrap.apiBaseUrl);
    const token = bootstrap.bearerToken.trim();
    if (!token) {
      throw new Error("Bearer token is required.");
    }
    this.#bearerToken = token;
  }

  dispose(): void {
    this.#bearerToken = "";
  }

  async getMatrix(): Promise<AccountMatrixView> {
    return this.#requestJson<AccountMatrixView>("GET", "/v1/matrix");
  }

  async inspectZone(zone: ZoneSlug): Promise<ZoneView> {
    return this.#requestJson<ZoneView>("GET", `/v1/zones/${encodeURIComponent(zone)}`);
  }

  async openPublicTownItem(cid: string): Promise<ApiItemResponse> {
    return this.#requestJson<ApiItemResponse>(
      "GET",
      `/v1/zones/public-town/items/${encodeURIComponent(cid)}`,
    );
  }

  async openItem(hexId: string): Promise<ApiItemResponse> {
    return this.#requestJson<ApiItemResponse>(
      "GET",
      `/v1/items/${encodeURIComponent(hexId)}`,
    );
  }

  async selectAccount(account: string): Promise<void> {
    await this.#requestJson<{ selectedAccount: string }>("POST", "/v1/session/select", {
      account,
    });
  }

  async previewPublish(audience: PublishAudience): Promise<PublishPreviewView> {
    return this.#requestJson<PublishPreviewView>("POST", "/v1/publish/preview", { audience });
  }

  async publishItem(
    audience: PublishAudience,
    plaintext: string,
    acknowledgedPreview: boolean,
  ): Promise<PublishResultView> {
    return this.#requestJson<PublishResultView>("POST", "/v1/publish", {
      audience,
      plaintextBase64: encodeUtf8Base64(plaintext),
      acknowledgedPreview,
    });
  }

  async previewRevocation(
    targetAccount: string,
    scope: RevocationScope,
  ): Promise<RevocationPreviewView> {
    return this.#requestJson<RevocationPreviewView>("POST", "/v1/revoke/preview", {
      targetAccount,
      scope,
    });
  }

  async revokeAccess(
    targetAccount: string,
    scope: RevocationScope,
    acknowledgedConsequences: boolean,
  ): Promise<RevokeResultView> {
    return this.#requestJson<RevokeResultView>("POST", "/v1/revoke", {
      targetAccount,
      scope,
      acknowledgedConsequences,
    });
  }

  async getRecoveryStatus(): Promise<RecoveryCeremonyView> {
    return this.#requestJson<RecoveryCeremonyView>("GET", "/v1/recovery/status");
  }

  async issueRecovery(): Promise<IssuedRecoveryView> {
    return this.#requestJson<IssuedRecoveryView>("POST", "/v1/recovery/issue");
  }

  async confirmRecoveryShare(share: string): Promise<RecoveryCeremonyView> {
    return this.#requestJson<RecoveryCeremonyView>("POST", "/v1/recovery/confirm", { share });
  }

  async drillRecovery(shares: string[]): Promise<RecoveryCeremonyView> {
    return this.#requestJson<RecoveryCeremonyView>("POST", "/v1/recovery/drill", { shares });
  }

  async activateRecovery(): Promise<RecoveryCeremonyView> {
    return this.#requestJson<RecoveryCeremonyView>("POST", "/v1/recovery/activate");
  }

  async cancelRecovery(): Promise<RecoveryCeremonyView> {
    return this.#requestJson<RecoveryCeremonyView>("POST", "/v1/recovery/cancel");
  }

  async recoverQuorum(shares: string[]): Promise<RecoveryUnlockView> {
    return this.#requestJson<RecoveryUnlockView>("POST", "/v1/recovery/recover", { shares });
  }

  async clearSession(): Promise<void> {
    await this.#requestNoContent("POST", "/v1/session/clear");
  }

  async checkSession(): Promise<{ valid: boolean; denial?: DenialReason }> {
    const resp = await fetch(`${this.baseUrl}/v1/session/check`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${this.#bearerToken}`,
      },
      cache: "no-store",
    });
    const body = (await resp.json().catch(() => ({}))) as {
      valid?: unknown;
      denial?: unknown;
    };
    if (body.valid === true) {
      return { valid: true };
    }
    if (isDenialReason(body.denial)) {
      return { valid: false, denial: body.denial };
    }
    if (!resp.ok) {
      throw new ApiHttpError(`Session check failed (${String(resp.status)})`, resp.status);
    }
    return { valid: false };
  }

  subscribeEvents(
    onEvent: (event: AppEvent) => void,
    onError?: (err: unknown) => void,
  ): () => void {
    const controller = new AbortController();

    const run = async (): Promise<void> => {
      try {
        const resp = await fetch(`${this.baseUrl}/v1/events`, {
          method: "GET",
          headers: {
            Authorization: `Bearer ${this.#bearerToken}`,
            Accept: "text/event-stream",
          },
          cache: "no-store",
          signal: controller.signal,
        });
        if (!resp.ok || !resp.body) {
          throw new ApiHttpError(`Event stream rejected (${String(resp.status)})`, resp.status);
        }

        const reader = resp.body.getReader();
        const decoder = new TextDecoder("utf-8");
        let buffer = "";

        for (;;) {
          const chunk = await reader.read();
          if (chunk.done) {
            break;
          }
          buffer += decoder.decode(chunk.value, { stream: true }).replaceAll("\r\n", "\n");
          let splitIndex = buffer.indexOf("\n\n");
          while (splitIndex !== -1) {
            const frame = buffer.slice(0, splitIndex);
            buffer = buffer.slice(splitIndex + 2);
            const parsed = parseSseFrame(frame);
            if (parsed !== null) {
              onEvent(parsed);
            }
            splitIndex = buffer.indexOf("\n\n");
          }
        }
      } catch (err: unknown) {
        if (controller.signal.aborted) {
          return;
        }
        onError?.(err);
      }
    };

    void run();
    return () => {
      controller.abort();
    };
  }

  async #requestJson<T>(method: "GET" | "POST", path: string, payload?: unknown): Promise<T> {
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.#bearerToken}`,
    };
    let body: string | undefined;
    if (payload !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(payload);
    }
    const init: RequestInit = {
      method,
      headers,
      cache: "no-store",
    };
    if (body !== undefined) {
      init.body = body;
    }
    const resp = await fetch(`${this.baseUrl}${path}`, init);

    if (!resp.ok) {
      const errBody = (await resp.json().catch(() => ({}))) as DenialPayload;
      if (isDenialReason(errBody.denial)) {
        throw new ApiDenialError(errBody.denial, resp.status);
      }
      if (errBody.error === "precondition_required" && typeof errBody.message === "string") {
        throw new ApiHttpError(errBody.message, resp.status);
      }
      const message =
        typeof errBody.message === "string"
          ? errBody.message
          : typeof errBody.error === "string"
            ? errBody.error
            : `Request failed (${String(resp.status)})`;
      throw new ApiHttpError(message, resp.status);
    }

    return (await resp.json()) as T;
  }

  async #requestNoContent(method: "POST", path: string): Promise<void> {
    const resp = await fetch(`${this.baseUrl}${path}`, {
      method,
      headers: {
        Authorization: `Bearer ${this.#bearerToken}`,
      },
      cache: "no-store",
    });
    if (!resp.ok) {
      throw new ApiHttpError(`Request failed (${String(resp.status)})`, resp.status);
    }
  }
}

function parseSseFrame(frame: string): AppEvent | null {
  const dataLines: string[] = [];
  for (const line of frame.split("\n")) {
    if (line.startsWith("data:")) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  if (dataLines.length === 0) {
    return null;
  }
  const raw = dataLines.join("\n");
  try {
    const parsed = JSON.parse(raw) as Partial<AppEvent>;
    if (
      parsed.type === "revisionChanged" ||
      parsed.type === "sessionSwitched" ||
      parsed.type === "sessionRevoked"
    ) {
      return parsed as AppEvent;
    }
    return null;
  } catch {
    return null;
  }
}
