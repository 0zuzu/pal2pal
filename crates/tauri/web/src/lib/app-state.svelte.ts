import type {
  BootstrapSnapshot,
  ChatMessage,
  FileOffer,
  InviteTicket,
  NetworkStatus,
  OpenInvite,
  PalSummary,
  PendingRequest,
  Transfer
} from "./types";

export const appState = $state({
  phase: "booting" as "booting" | "onboarding" | "error" | "ready",
  error: "",
  notice: "",
  snapshot: null as BootstrapSnapshot | null,
  network: { status: "offline", error: null } as NetworkStatus,
  page: "chat" as "chat" | "pals" | "transfers" | "settings",
  settingsTab: "profile" as "profile" | "appearance" | "network" | "backups" | "cache" | "monitor",
  pals: [] as PalSummary[],
  selectedPalId: null as string | null,
  messages: [] as ChatMessage[],
  hasOlderMessages: false,
  loadingOlder: false,
  requests: [] as PendingRequest[],
  meetingBadgeIds: [] as string[],
  tickets: [] as InviteTicket[],
  openedInvite: null as OpenInvite | null,
  transfers: [] as Transfer[],
  offers: [] as FileOffer[],
  search: ""
});

export function updateSnapshot(snapshot: BootstrapSnapshot): void {
  appState.snapshot = snapshot;
  appState.pals = snapshot.pals;
  appState.phase = "ready";
}
