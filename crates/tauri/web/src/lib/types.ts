export type Profile = {
  display_name: string;
  about_me: string;
  created_at: number;
};

export type PalSummary = {
  palId: string;
  displayName: string;
  aboutMe: string;
  /** Unix timestamp in seconds. */
  createdAt: number;
  lastMessagePreview: string | null;
  lastMessageDirection: "incoming" | "outgoing" | null;
  /** Unix timestamp in milliseconds. */
  lastMessageAt: number | null;
  latestLocalSeq: number | null;
  unreadCount: number;
};

export type Config = {
  network: {
    preferred_port: number;
  };
  files: {
    download_dir: string | null;
    auto_resume_downloads: boolean;
  };
};

export type BootstrapSnapshot = {
  profile: Profile;
  pals: PalSummary[];
  config: Config;
  autoStartNetwork: boolean;
};

export type NetworkStatus = {
  status: "offline" | "starting" | "online";
  error: string | null;
};

export type NetworkStartResult = {
  started: boolean;
  usedAutomaticPortFallback: boolean;
};

export type ChatMessage = {
  id: string;
  palId: string;
  localSeq: number;
  direction: "incoming" | "outgoing";
  body: string;
  attachment: ChatAttachment | null;
  /** Unix timestamp in milliseconds. */
  createdAt: number;
  status: "pending" | "sending" | "retrying" | "delivered" | "failed";
  failureReason: string | null;
};

export type ChatAttachment = {
  grantId: string;
  name: string;
  size: number;
  mediaType: string;
  width: number | null;
  height: number | null;
  previewBytes: number[] | null;
};

export type ChatEvent =
  | { kind: "new_message"; message: ChatMessage }
  | { kind: "status_changed"; message: ChatMessage };

export type PalProfile = {
  display_name: string;
  about_me: string;
  created_at: number;
};

export type PendingRequest = {
  requestId: string;
  ticketId: string;
  ticketLabel: string;
  inviteeProfile: PalProfile;
  createdAt: number;
};

export type OpenInvite = {
  handle: string;
  profile: PalProfile;
};

export type InviteTicket = {
  ticketId: string;
  label: string;
  ticket: string | null;
  createdAt: number;
  expiresAt: number;
  expired: boolean;
  usesTotal: number;
  usesConsumed: number;
  closed: boolean;
};

export type Transfer = {
  id: string;
  offerId: string;
  fromPalId: string;
  name: string;
  size: number;
  done: number | null;
  status: string;
  error: string | null;
  destination: string;
  speedBytesPerSec: number;
  path: string;
  rttMs: number | null;
  resumable: boolean;
};

export type FileOffer = {
  id: string;
  name: string;
  size: number;
  path: string;
  available: boolean;
  recipients: string[];
};

export type ChatEventPayload = ChatEvent;
