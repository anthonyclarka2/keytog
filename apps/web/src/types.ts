export type DenialReason =
  | "unverifiedAccount"
  | "missingCastleKey"
  | "townAdmissionRevoked"
  | "authorityUnreachable"
  | "revocationFenceActive"
  | "insufficientRecoveryShares"
  | "wrongAccountForDevice"
  | "alphaVaultUnsupported"
  | "itemUnavailableOrDenied";

export const DENIAL_EXPLANATIONS: Readonly<Record<DenialReason, string>> = {
  unverifiedAccount: "Account is not verified or enrolled for this device.",
  missingCastleKey: "Account is admitted to Town, but has not been issued a Castle key.",
  townAdmissionRevoked: "Account does not have active Town admission.",
  authorityUnreachable: "Authority is unreachable; only Public Town is available.",
  revocationFenceActive:
    "Revocation fence is active; protected zone access is paused until rekey finishes.",
  insufficientRecoveryShares: "At least 3 distinct valid recovery shares are required.",
  wrongAccountForDevice: "Selected device key does not belong to this account.",
  alphaVaultUnsupported:
    "Alpha vaults are not supported by beta operations; use beta restore.",
  itemUnavailableOrDenied:
    "Item is unavailable or access is denied for the active account.",
};

export type ZoneSlug = "public-town" | "restricted-town" | "castle" | "keep";

export type StorageLocationView =
  | { kind: "localReplica"; path: string }
  | { kind: "publicPds"; origin: string }
  | { kind: "spacePds"; origin: string; space_ref?: string; spaceRef?: string }
  | { kind: "s3Replica"; bucket: string }
  | { kind: "authorityProxied"; origin: string };

export type ZoneAccessLevel =
  | { level: "public" }
  | { level: "admitted" }
  | { level: "member" }
  | { level: "principal" }
  | { level: "denied"; reason: DenialReason };

export interface AccountRowView {
  account: string;
  approvedDevices: string[];
  townPublic: ZoneAccessLevel;
  townRestricted: ZoneAccessLevel;
  castle: ZoneAccessLevel;
  keep: ZoneAccessLevel;
  isDelegate: boolean;
  isPublisher: boolean;
  isPrincipal: boolean;
}

export interface AccountMatrixView {
  vaultId: string;
  repositoryDid: string;
  revision: number;
  authorityReachable: boolean;
  offlineBanner: string | null;
  selectedAccount: string | null;
  rows: AccountRowView[];
}

export interface ItemSummaryView {
  objectId: string;
  zone: string;
  revision: number;
  audienceLabel: string;
  creator: string;
}

export interface ZoneView {
  zone: string;
  storageLocation: StorageLocationView;
  authorityReachable: boolean;
  offlineBanner: string | null;
  fenced: boolean;
  allowedActions: string[];
  denial: DenialReason | null;
  items: ItemSummaryView[];
}

export interface ItemDetailView {
  objectId: string;
  zone: string;
  revision: number;
  audienceLabel: string;
  readers: string[] | null;
  contentLen: number;
}

export interface ApiItemResponse {
  detail: ItemDetailView;
  contentBase64: string;
}

export type AppEvent =
  | { type: "revisionChanged"; revision: number }
  | { type: "sessionSwitched"; account: string | null }
  | { type: "sessionRevoked"; reason: DenialReason }
  | { type: "resyncRequired" };

export interface ApiBootstrap {
  apiBaseUrl: string;
  bearerToken: string;
}

export type PublishAudience =
  | { kind: "publicTown" }
  | { kind: "restrictedTown" }
  | { kind: "castle" }
  | { kind: "castleAccounts"; accounts: string[] }
  | { kind: "keep" };

export interface PreviewBinding {
  vaultId: string;
  actingAccount: string;
  actingDevice: string;
  authorityRevision: number;
}

export interface PublishPreviewView {
  binding: PreviewBinding;
  vaultId: string;
  repositoryDid: string;
  zone: string;
  audienceLabel: string;
  storageLocation: StorageLocationView;
  recipients: string[] | null;
  isPublicPlaintext: boolean;
  warnings: string[];
}

export interface PublishResultView {
  objectId: string;
  zone: string;
  revision: number;
  audienceLabel: string;
}

export type RevocationScope = "account" | "castleOnly";

export interface RevocationPreviewView {
  binding: PreviewBinding;
  targetAccount: string;
  scope: RevocationScope;
  headline: string;
  consequences: string[];
  affectedZones: string[];
  fencedDuringCutover: boolean;
  revokesHistoricalCopies: boolean;
}

export interface RevokeResultView {
  targetAccount: string;
  scope: RevocationScope;
  revision: number;
}

export interface RecoveryCeremonyView {
  vaultId: string;
  activeGeneration: number | null;
  pendingGeneration: number | null;
  confirmedShareIds: number[];
  requiredConfirmations: number;
  drilled: boolean;
  canActivate: boolean;
  canAdminister: boolean;
  distributionWarnings: string[];
}

export interface IssuedRecoveryView {
  generation: number;
  revision: number;
  shares: string[];
  distributionWarnings: string[];
  status: RecoveryCeremonyView;
}

export interface RecoveryUnlockView {
  vaultId: string;
  revision: number;
  recoveredIdentity: string;
  warning: string;
}

export function isDenialReason(value: unknown): value is DenialReason {
  return typeof value === "string" && value in DENIAL_EXPLANATIONS;
}

export function formatStorageLocation(loc: StorageLocationView): string {
  switch (loc.kind) {
    case "localReplica":
      return `Local replica (${loc.path})`;
    case "publicPds":
      return `Public PDS (${loc.origin})`;
    case "spacePds": {
      const ref = loc.spaceRef ?? loc.space_ref ?? "";
      return `Space PDS (${loc.origin}${ref ? ` — ${ref}` : ""})`;
    }
    case "s3Replica":
      return `S3 replica (${loc.bucket})`;
    case "authorityProxied":
      return `Authority proxied (${loc.origin})`;
  }
}
