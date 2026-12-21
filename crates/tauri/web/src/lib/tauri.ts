import { invoke, isTauri } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type { UnlistenFn } from "@tauri-apps/api/event";
import type {
  BootstrapSnapshot,
  ChatEvent,
  ChatMessage,
  Config,
  FileOffer,
  InviteTicket,
  NetworkStartResult,
  NetworkStatus,
  OpenInvite,
  PalSummary,
  PendingRequest,
  Transfer
} from "./types";

export const offlinePreviewRequested =
  import.meta.env.DEV && new URLSearchParams(window.location.search).get("preview") === "offline";
export const isBrowserPreview = offlinePreviewRequested && !isTauri();

export const commands = {
  loadLocalState: (displayName: string | null = null) =>
    invoke<BootstrapSnapshot | null>("load_local_state", { displayName }),
  startNetwork: () => invoke<NetworkStartResult>("start_network"),
  stopNetwork: () => invoke<void>("stop_network"),
  getNetworkStatus: () => invoke<NetworkStatus>("get_network_status"),
  listPalSummaries: () => invoke<PalSummary[]>("list_pal_summaries"),
  removePal: (palId: string) => invoke<boolean>("remove_pal", { palId }),
  createInviteTicket: (label: string, uses: number, ttl: number) =>
    invoke<InviteTicket>("create_invite_ticket", { label, uses, ttl }),
  listInviteTickets: () => invoke<InviteTicket[]>("list_invite_tickets"),
  cancelInviteTicket: (ticketId: string) => invoke<void>("cancel_invite_ticket", { ticketId }),
  pendingMeetingRequests: () => invoke<PendingRequest[]>("pending_meeting_requests"),
  acceptMeetingRequest: (requestId: string) =>
    invoke<string | null>("accept_meeting_request", { requestId }),
  declineMeetingRequest: (requestId: string) =>
    invoke<void>("decline_meeting_request", { requestId }),
  openInvite: (ticket: string) => invoke<OpenInvite>("open_invite", { ticket }),
  acceptInvite: (handle: string) => invoke<string>("accept_invite", { handle }),
  declineInvite: (handle: string) => invoke<void>("decline_invite", { handle }),
  startChat: (palId: string) => invoke<void>("start_chat", { palId }),
  sendChatMessage: (palId: string, body: string) =>
    invoke<ChatMessage>("send_chat_message", { palId, body }),
  sendFileAttachment: (palId: string, path: string) =>
    invoke<ChatMessage>("send_file_attachment", { palId, path }),
  sendChatMedia: (
    palId: string,
    name: string,
    mediaType: string,
    bytes: number[],
    width: number | null,
    height: number | null,
    previewBytes: number[] | null
  ) => invoke<ChatMessage>("send_chat_media", {
    palId,
    name,
    mediaType,
    bytes,
    width,
    height,
    previewBytes
  }),
  startChatAttachmentDownload: (palId: string, messageId: string, destination: string | null) =>
    invoke<number>("start_chat_attachment_download", { palId, messageId, destination }),
  readOutgoingChatMedia: (palId: string, messageId: string) =>
    invoke<number[] | null>("read_outgoing_chat_media", { palId, messageId }),
  readIncomingChatMedia: (palId: string, messageId: string) =>
    invoke<number[] | null>("read_incoming_chat_media", { palId, messageId }),
  hasCachedChatAttachment: (palId: string, messageId: string) =>
    invoke<boolean>("has_cached_chat_attachment", { palId, messageId }),
  downloadChatMediaToCache: (palId: string, messageId: string) =>
    invoke<number | null>("download_chat_media_to_cache", { palId, messageId }),
  saveChatAttachment: (palId: string, messageId: string, destination: string) =>
    invoke<number | null>("save_chat_attachment", { palId, messageId, destination }),
  shareChatAttachment: (sourcePalId: string, messageId: string, targetPalId: string) =>
    invoke<ChatMessage>("share_chat_attachment", { sourcePalId, messageId, targetPalId }),
  retryChatMessage: (palId: string, messageId: string) =>
    invoke<void>("retry_chat_message", { palId, messageId }),
  getChatHistory: (palId: string, beforeLocalSeq: number | null, limit: number) =>
    invoke<ChatMessage[]>("get_chat_history", { palId, beforeLocalSeq, limit }),
  markChatRead: (palId: string, throughLocalSeq: number) =>
    invoke<number>("mark_chat_read", { palId, throughLocalSeq }),
  listFileOffers: () => invoke<FileOffer[]>("list_file_offers"),
  revokeFileOffer: (id: string) => invoke<void>("revoke_file_offer", { id }),
  listTransfers: () => invoke<Transfer[]>("list_transfers"),
  getConfig: () => invoke<Config>("get_config"),
  setPreferredPort: (port: number) =>
    invoke<void>("set_preferred_port", { port })
};


export const events = {
  chat: (handler: (event: ChatEvent) => void) => listen<ChatEvent>("chat-event", (event) => handler(event.payload)),
  chatLagged: (handler: () => void) => listen<number>("chat-event-lagged", () => handler()),
  meeting: (handler: () => void) => listen<unknown>("meeting-event", () => handler()),
  meetingLagged: (handler: () => void) => listen<number>("meeting-event-lagged", () => handler()),
  networkStatus: (handler: (status: NetworkStatus) => void) =>
    listen<NetworkStatus>("network-status", (event) => handler(event.payload))
};

export type Unlisteners = UnlistenFn[];
