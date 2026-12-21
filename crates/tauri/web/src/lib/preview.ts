import type {
  BootstrapSnapshot,
  ChatMessage,
  FileOffer,
  InviteTicket,
  PendingRequest,
  Transfer
} from "./types";
import { DEFAULT_PREFERRED_PORT } from "./settings-defaults";

const now = Math.floor(Date.now() / 1000);
const avaId = "preview-pal-ava";
const rowanId = "preview-pal-rowan";

export const previewSnapshot: BootstrapSnapshot = {
  profile: {
    display_name: "Casey",
    about_me: "Here for good conversations and big files.",
    created_at: now - 86_400 * 80
  },
  pals: [
    {
      palId: avaId,
      displayName: "Ava Chen",
      aboutMe: "Usually out hiking.",
      createdAt: now - 86_400 * 30,
      lastMessagePreview: "That sounds perfect — see you Saturday!",
      lastMessageDirection: "incoming",
      lastMessageAt: now - 900,
      latestLocalSeq: 18,
      unreadCount: 2
    },
    {
      palId: rowanId,
      displayName: "Rowan",
      aboutMe: "Music, plants, and terrible puns.",
      createdAt: now - 86_400 * 12,
      lastMessagePreview: "Sent you the album artwork.",
      lastMessageDirection: "outgoing",
      lastMessageAt: now - 86_400,
      latestLocalSeq: 14,
      unreadCount: 0
    }
  ],
  config: {
    network: { preferred_port: DEFAULT_PREFERRED_PORT },
    files: { download_dir: null, auto_resume_downloads: true }
  },
  autoStartNetwork: false
};

export const previewMessages: ChatMessage[] = [
  {
    id: "preview-message-1",
    palId: avaId,
    localSeq: 16,
    direction: "incoming",
    body: "Hey! I found a trail with a really good view of the lake.",
    attachment: null,
    createdAt: now - 3600,
    status: "delivered",
    failureReason: null
  },
  {
    id: "preview-message-2",
    palId: avaId,
    localSeq: 17,
    direction: "outgoing",
    body: "That sounds perfect — what time were you thinking?",
    attachment: null,
    createdAt: now - 3300,
    status: "delivered",
    failureReason: null
  },
  {
    id: "preview-message-3",
    palId: avaId,
    localSeq: 18,
    direction: "incoming",
    body: "That sounds perfect — see you Saturday!",
    attachment: null,
    createdAt: now - 900,
    status: "delivered",
    failureReason: null
  }
];

export const previewRequests: PendingRequest[] = [
  {
    requestId: "preview-request-1",
    ticketId: "preview-ticket-1",
    ticketLabel: "Weekend friends",
    inviteeProfile: {
      display_name: "Morgan Lee",
      about_me: "I like making things and meeting kind people.",
      created_at: now - 3600
    },
    createdAt: now - 240
  }
];

export const previewTickets: InviteTicket[] = [
  {
    ticketId: "preview-ticket-2",
    label: "Friends",
    ticket: "pal2pal-preview-invite-ticket",
    createdAt: now - 3600,
    expiresAt: now + 86_400,
    expired: false,
    usesTotal: 3,
    usesConsumed: 1,
    closed: false
  }
];

export const previewTransfers: Transfer[] = [
  {
    id: "preview-transfer-1",
    offerId: "preview-offer-transfer-1",
    fromPalId: avaId,
    name: "weekend-photos.zip",
    size: 12_500_000,
    done: 4_200_000,
    status: "paused",
    error: null,
    destination: "Downloads/weekend-photos.zip",
    speedBytesPerSec: 0,
    path: "unknown",
    rttMs: null,
    resumable: true
  }
];

export const previewOffers: FileOffer[] = [
  {
    id: "preview-offer-1",
    name: "lake-trail-map.pdf",
    size: 890_000,
    path: "Shared/lake-trail-map.pdf",
    available: true,
    recipients: ["Ava Chen"]
  }
];
