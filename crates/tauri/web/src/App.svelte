<script lang="ts">
  import { onMount, tick } from "svelte";
  import { open, save } from "@tauri-apps/plugin-dialog";
  import { isTauri } from "@tauri-apps/api/core";
  import { getCurrentWebview } from "@tauri-apps/api/webview";
  import { getCurrentWindow } from "@tauri-apps/api/window";
  import { appState, updateSnapshot } from "./lib/app-state.svelte";
  import {
    commands,
    events,
    isBrowserPreview,
    offlinePreviewRequested,
    type Unlisteners
  } from "./lib/tauri";
  import { formatBytes, formatSpeed, inlineMarkdown, messageTime, percent, relativeTime, type DateTimePreferences } from "./lib/format";
  import { availableTimeZones, loadDateTimePreferences, saveDateTimePreferences } from "./lib/date-preferences";
  import {
    DEFAULT_DATE_TIME_PREFERENCES,
    DEFAULT_PREFERRED_PORT,
    DEFAULT_THEME
  } from "./lib/settings-defaults";
  import type { ChatMessage, ChatEvent, Transfer } from "./lib/types";
  import {
    previewMessages,
    previewOffers,
    previewRequests,
    previewSnapshot,
    previewTickets,
    previewTransfers
  } from "./lib/preview";

  let displayName = $state("");
  let onboardingError = $state("");
  let wiggle = $state(false);
  let composer = $state("");
  let composerInput = $state<HTMLTextAreaElement>();
  let chatList = $state<HTMLDivElement>();
  let mediaViewer = $state<{ message: ChatMessage; src: string; cached: boolean } | null>(null);
  let mediaShareTarget = $state("");
  let mediaDownloadStarted = $state(false);
  const previewUrls = new Map<string, string>();
  const fullMediaUrls = new Map<string, string>();
  let inviteTicket = $state("");
  let ticketLabel = $state("");
  let ticketUses = $state(1);
  let ticketTtl = $state(24);
  let port = $state(String(DEFAULT_PREFERRED_PORT));
  let savedPort = $state(DEFAULT_PREFERRED_PORT);
  let portError = $derived(validatePreferredPort(port));
  let settingsSearch = $state("");
  let advancedSettings = $state(false);
  type ThemePreference = "system" | "light" | "dark";
  let theme = $state<ThemePreference>(storedTheme());
  let dateTime = $state<DateTimePreferences>(loadDateTimePreferences());
  const timeZones = availableTimeZones();
  let chatBusy = $state(false);
  let historyRequestId = 0;
  let olderRequestId = 0;
  let focused = document.hasFocus();
  let openInviteResult = $state("");
  let eventUnlisteners: Unlisteners = [];
  let selectedPal = $derived(appState.pals.find((pal) => pal.palId === appState.selectedPalId) ?? null);
  let filteredPals = $derived.by(() => {
    const query = appState.search.trim().toLocaleLowerCase();
    return [...appState.pals]
      .filter((pal) => !query || pal.displayName.toLocaleLowerCase().includes(query))
      .sort((a, b) => (b.latestLocalSeq ?? -1) - (a.latestLocalSeq ?? -1) ||
        a.displayName.localeCompare(b.displayName));
  });
  let meetingCount = $derived(appState.meetingBadgeIds.length);
  let networkLabel = $derived(
    appState.network.status === "online" ? "Online" :
      appState.network.status === "starting" ? "Connecting…" : "Offline"
  );
  let selectedChatStatus = $derived(networkLabel);

  function formatMessageDate(timestamp: number): string {
    return messageTime(timestamp, dateTime);
  }

  function formatRecentDate(timestamp: number | null): string {
    return relativeTime(timestamp, dateTime);
  }

  function validatePreferredPort(value: string): string | null {
    if (!/^\d{1,5}$/.test(value)) {
      return "Enter a whole-number port from 1024 to 65535, or 0 for automatic selection.";
    }
    const numericPort = Number(value);
    if (numericPort !== 0 && numericPort < 1024) {
      return "Ports below 1024 are reserved. Use 0 for automatic selection or a port from 1024 to 65535.";
    }
    if (numericPort > 65535) {
      return "Port numbers cannot exceed 65535.";
    }
    return null;
  }

  function saveDateTime(): void {
    try {
      saveDateTimePreferences(dateTime);
    } catch (error) {
      showError(error);
    }
  }

  function updateTimeZone(event: Event): void {
    const value = (event.currentTarget as HTMLSelectElement).value;
    if (value !== "system" && !timeZones.includes(value)) return;
    dateTime.timeZone = value;
    saveDateTime();
  }

  function updateDateFormat(event: Event): void {
    const value = (event.currentTarget as HTMLSelectElement).value;
    if (value !== "system" && value !== "month-first" && value !== "day-first" && value !== "iso") return;
    dateTime.dateFormat = value;
    saveDateTime();
  }

  function updateHourFormat(event: Event): void {
    const value = (event.currentTarget as HTMLSelectElement).value;
    if (value !== "system" && value !== "12" && value !== "24") return;
    dateTime.hourFormat = value;
    saveDateTime();
  }

  function toggleSpoiler(event: Event): void {
    if (event instanceof KeyboardEvent && event.key !== "Enter" && event.key !== " ") return;
    const target = event.target;
    if (!(target instanceof Element)) return;
    const spoiler = target.closest(".spoiler");
    if (!spoiler) return;
    event.preventDefault();
    const revealed = spoiler.classList.toggle("revealed");
    spoiler.setAttribute("aria-pressed", String(revealed));
    spoiler.setAttribute("aria-label", revealed ? "Spoiler revealed" : "Spoiler, press Enter to reveal");
  }

  function storedTheme(): ThemePreference {
    const saved = localStorage.getItem("pal2pal-theme");
    return saved === "light" || saved === "dark" ? saved : "system";
  }

  function applyNativeWindowTheme(preference: ThemePreference): Promise<void> {
    const light = preference === "light" ||
      (preference === "system" && window.matchMedia("(prefers-color-scheme: light)").matches);
    return getCurrentWindow().setBackgroundColor(
      light ? [244, 245, 248, 255] : [17, 19, 24, 255]
    );
  }

  function updateTheme(event: Event): void {
    const preference = (event.currentTarget as HTMLSelectElement).value;
    if (preference !== "system" && preference !== "light" && preference !== "dark") return;
    setTheme(preference);
  }

  function setTheme(preference: ThemePreference): void {
    theme = preference;
    localStorage.setItem("pal2pal-theme", preference);
    if (preference === "system") document.documentElement.removeAttribute("data-theme");
    else document.documentElement.dataset.theme = preference;
    if (!isBrowserPreview) {
      void action(() => applyNativeWindowTheme(preference));
    }
  }

  function resetTheme(): void {
    setTheme(DEFAULT_THEME);
  }

  function resetTimeZone(): void {
    dateTime.timeZone = DEFAULT_DATE_TIME_PREFERENCES.timeZone;
    saveDateTime();
  }

  function resetDateFormat(): void {
    dateTime.dateFormat = DEFAULT_DATE_TIME_PREFERENCES.dateFormat;
    saveDateTime();
  }

  function resetHourFormat(): void {
    dateTime.hourFormat = DEFAULT_DATE_TIME_PREFERENCES.hourFormat;
    saveDateTime();
  }

  function resizeComposer(): void {
    if (!composerInput) return;
    composerInput.style.height = "auto";
    composerInput.style.height = `${Math.min(composerInput.scrollHeight, 120)}px`;
  }

  async function focusComposer(): Promise<void> {
    await tick();
    composerInput?.focus();
    resizeComposer();
  }

  function addPalImmediately(palId: string, displayName: string, aboutMe: string, createdAt: number): void {
    if (appState.pals.some((pal) => pal.palId === palId)) return;
    appState.pals = [{
      palId,
      displayName,
      aboutMe,
      createdAt,
      lastMessagePreview: null,
      lastMessageDirection: null,
      lastMessageAt: null,
      latestLocalSeq: null,
      unreadCount: 0
    }, ...appState.pals];
  }
  let messageStatus = (message: ChatMessage) => {
    if (message.status === "failed") return "Failed";
    if (message.status === "sending") return "Sending";
    if (message.status === "retrying") return "Retrying";
    if (message.status === "delivered") return "Delivered";
    return "Queued";
  };

  $effect(() => {
    if (appState.page !== "transfers" && appState.page !== "chat") return;
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible" &&
        appState.transfers.some((transfer) => ["starting", "downloading", "saving"].includes(transfer.status))) {
        void refreshTransfers().catch(showError);
      }

    }, 5000);
    return () => window.clearInterval(timer);
  });

  function showError(error: unknown): void {
    appState.notice = error instanceof Error ? error.message : String(error);
  }

  async function action<T>(operation: () => Promise<T>): Promise<T | undefined> {
    appState.notice = "";
    try {
      return await operation();
    } catch (error) {
      showError(error);
      return undefined;
    }
  }

  async function refreshPals(): Promise<void> {
    if (isBrowserPreview) return;
    appState.pals = await commands.listPalSummaries();
    if (appState.selectedPalId && !appState.pals.some((pal) => pal.palId === appState.selectedPalId)) {
      appState.selectedPalId = null;
    }
  }

  async function refreshMeetings(): Promise<void> {
    if (isBrowserPreview) return;
    if (appState.network.status !== "online") return;
    const previousIds = new Set(appState.requests.map((request) => request.requestId));
    const requests = await commands.pendingMeetingRequests();
    appState.requests = requests;
    appState.tickets = await commands.listInviteTickets();
    const activeIds = new Set(requests.map((request) => request.requestId));
    if (appState.page === "pals") {
      appState.meetingBadgeIds = [];
    } else {
      appState.meetingBadgeIds = [
        ...new Set([
          ...appState.meetingBadgeIds.filter((id) => activeIds.has(id)),
          ...requests.filter((request) => !previousIds.has(request.requestId)).map((request) => request.requestId)
        ])
      ];
    }
  }

  async function refreshTransfers(): Promise<void> {
    if (isBrowserPreview) return;
    [appState.transfers, appState.offers] = await Promise.all([
      commands.listTransfers(),
      commands.listFileOffers()
    ]);
    const viewer = mediaViewer;
    if (viewer && !viewer.cached && viewer.message.direction === "incoming") {
      const bytes = await commands.readIncomingChatMedia(
        viewer.message.palId,
        viewer.message.id
      );
      if (bytes?.length && mediaViewer?.message.id === viewer.message.id &&
          mediaViewer.message.palId === viewer.message.palId) {
        setFullMediaSource(viewer.message, bytes);
        mediaDownloadStarted = false;
      } else if (await commands.hasCachedChatAttachment(viewer.message.palId, viewer.message.id) &&
          mediaViewer?.message.id === viewer.message.id) {
        mediaViewer = { ...viewer, cached: true };
      }
    }
  }

  async function loadHistory(preserveAnchor = false, windowSize = 50): Promise<void> {
    const peer = appState.selectedPalId;
    if (!peer) return;
    const requestId = ++historyRequestId;
    olderRequestId += 1;
    appState.loadingOlder = false;
    const anchor = preserveAnchor && chatList?.firstElementChild
      ? chatList.firstElementChild.getBoundingClientRect().top
      : null;
    const limit = Math.min(1000, Math.max(50, windowSize));
    const history = await commands.getChatHistory(peer, null, limit);
    if (requestId !== historyRequestId || peer !== appState.selectedPalId) return;
    appState.messages = history;
    appState.hasOlderMessages = history.length === limit;
    await tick();
    if (requestId !== historyRequestId || peer !== appState.selectedPalId) return;
    if (anchor !== null && chatList?.firstElementChild) {
      chatList.scrollTop += chatList.firstElementChild.getBoundingClientRect().top - anchor;
    } else if (chatList) {
      chatList.scrollTop = chatList.scrollHeight;
    }
    if (appState.page === "chat") composerInput?.focus();
    await markReadIfVisible();
  }

  async function loadOlderMessages(): Promise<void> {
    if (appState.loadingOlder || !appState.hasOlderMessages || !appState.selectedPalId) return;
    const first = appState.messages[0];
    if (!first) return;
    const peer = appState.selectedPalId;
    const requestId = ++olderRequestId;
    appState.loadingOlder = true;
    const anchor = chatList?.firstElementChild?.getBoundingClientRect().top ?? null;
    try {
      const older = await commands.getChatHistory(peer, first.localSeq, 50);
      if (requestId !== olderRequestId || peer !== appState.selectedPalId ||
        first.localSeq !== appState.messages[0]?.localSeq) return;
      appState.messages = [...older, ...appState.messages];
      appState.hasOlderMessages = older.length === 50;
      await tick();
      if (anchor !== null && chatList?.firstElementChild) {
        chatList.scrollTop += chatList.firstElementChild.getBoundingClientRect().top - anchor;
      }
    } catch (error) {
      showError(error);
    } finally {
      if (requestId === olderRequestId) appState.loadingOlder = false;
    }
  }

  async function markReadIfVisible(): Promise<void> {
    if (isBrowserPreview || !focused || appState.page !== "chat" || !appState.selectedPalId || !appState.messages.length) return;
    const latest = Math.max(...appState.messages.map((message) => message.localSeq));
    await action(async () => {
      await commands.markChatRead(appState.selectedPalId!, latest);
      await refreshPals();
    });
  }

  async function selectPal(palId: string): Promise<void> {
    appState.selectedPalId = palId;
    appState.page = "chat";
    appState.messages = [];
    appState.hasOlderMessages = false;
    appState.loadingOlder = false;
    olderRequestId += 1;
    if (chatList) chatList.scrollTop = 0;
    if (isBrowserPreview) {
      appState.messages = palId === previewSnapshot.pals[0].palId ? previewMessages : [];
    } else {
      await action(() => loadHistory());
    }
    await focusComposer();
    if (appState.network.status === "online") {
      void action(() => commands.startChat(palId));
    }
    await markReadIfVisible();
  }

  async function handleChatEvent(event: ChatEvent): Promise<void> {
    const message = event.message;
    if (message.direction === "incoming") {
      await refreshPals();
      if (message.attachment) await refreshTransfers();
    }
    if (message.palId === appState.selectedPalId) {
      if (event.kind === "new_message" && !appState.messages.some((item) => item.id === message.id)) {
        appState.messages = [...appState.messages, message];
        await tick();
        if (chatList) chatList.scrollTop = chatList.scrollHeight;
      } else {
        appState.messages = appState.messages.map((item) => item.id === message.id ? message : item);
      }
      await markReadIfVisible();
    }
  }

  async function handleChatLag(): Promise<void> {
    await loadHistory(true, appState.messages.length);
    await refreshPals();
  }

  async function boot(): Promise<void> {
    if (!isTauri() && !isBrowserPreview) {
      appState.phase = "error";
      appState.error = "Pal2Pal must be opened as a desktop app.";
      return;
    }
    appState.phase = "booting";
    appState.error = "";
    const snapshot = isBrowserPreview
      ? previewSnapshot
      : await action(() => commands.loadLocalState());
    if (snapshot === undefined) {
      appState.phase = "error";
      appState.error = appState.notice;
      return;
    }
    if (!snapshot) {
      appState.phase = "onboarding";
      return;
    }
    updateSnapshot(snapshot);
    if (isBrowserPreview) {
      appState.network = { status: "offline", error: null };
      appState.transfers = previewTransfers;
      appState.offers = previewOffers;
      appState.requests = previewRequests;
      appState.tickets = previewTickets;
      appState.meetingBadgeIds = previewRequests.map((request) => request.requestId);
    }
    void action(refreshTransfers);
    port = String(snapshot.config.network.preferred_port);
    savedPort = snapshot.config.network.preferred_port;
    const status = isBrowserPreview ? null : await action(() => commands.getNetworkStatus());
    if (status) appState.network = status;
    if (appState.pals.length) {
      const recent = [...appState.pals].sort((a, b) =>
        (b.latestLocalSeq ?? -1) - (a.latestLocalSeq ?? -1))[0];
      appState.selectedPalId = recent.palId;
      if (isBrowserPreview) appState.messages = previewMessages;
      else await loadHistory();
      await focusComposer();
    } else {
      appState.page = "pals";
    }
    if (offlinePreviewRequested || !snapshot.autoStartNetwork) {
      appState.notice = isBrowserPreview
        ? "Offline UI preview — sample local data; network actions are disabled."
        : "Offline preview — your local core data is loaded and endpoint startup was skipped.";
      return;
    }
    void action(async () => {
      appState.network = { status: "starting", error: null };
      const result = await commands.startNetwork();
      if (result.started) {
        appState.network = { status: "online", error: null };
      }
      notifyPortFallback(result.usedAutomaticPortFallback);
      if (result.started) await refreshMeetings();
    }).then(async () => {
      if (appState.network.status === "online") await refreshMeetings();
    });
  }

  async function createIdentity(): Promise<void> {
    const name = displayName.trim();
    if (!name || [...name].length > 32) {
      onboardingError = !name ? "Please enter a display name." : "Use 32 characters or fewer.";
      wiggle = false;
      requestAnimationFrame(() => { wiggle = true; });
      return;
    }
    onboardingError = "";
    const snapshot = await action(() => commands.loadLocalState(name));
    if (!snapshot) return;
    updateSnapshot(snapshot);
    void action(refreshTransfers);
    port = String(snapshot.config.network.preferred_port);
    savedPort = snapshot.config.network.preferred_port;
    appState.page = "pals";
    if (offlinePreviewRequested || !snapshot.autoStartNetwork) {
      appState.network = { status: "offline", error: null };
      appState.notice = isBrowserPreview
        ? "Offline UI preview — sample local data; network actions are disabled."
        : "Offline preview — your local core data is loaded and endpoint startup was skipped.";
      return;
    }
    void action(async () => {
      appState.network = { status: "starting", error: null };
      const result = await commands.startNetwork();
      if (result.started) appState.network = { status: "online", error: null };
      notifyPortFallback(result.usedAutomaticPortFallback);
    });
  }

  async function toggleNetwork(): Promise<void> {
    if (appState.network.status === "online") {
      appState.network = { status: "offline", error: null };
      await action(() => commands.stopNetwork());
      await refreshTransfers();
      return;
    }
    if (appState.network.status === "starting") return;
    appState.network = { status: "starting", error: null };
    const started = await action(() => commands.startNetwork());
    if (started?.started) {
      appState.network = { status: "online", error: null };
      notifyPortFallback(started.usedAutomaticPortFallback);
      await refreshMeetings();
    }
  }

  function notifyPortFallback(usedFallback: boolean): void {
    if (usedFallback) {
      appState.notice = "The preferred network port is already in use. Connected using an automatically assigned port instead.";
    }
  }

  async function sendMessage(): Promise<void> {
    const body = composer.trimEnd();
    if (!body.trim() || !selectedPal || appState.network.status !== "online" || chatBusy) return;
    chatBusy = true;
    const message = await action(() => commands.sendChatMessage(selectedPal!.palId, body));
    if (message) {
      composer = "";
      await tick();
      resizeComposer();
      if (!appState.messages.some((item) => item.id === message.id)) {
        appState.messages = [...appState.messages, message];
        await tick();
        if (chatList) chatList.scrollTop = chatList.scrollHeight;
      }
      await refreshPals();
    }
    chatBusy = false;
  }

  async function sendFileAttachment(): Promise<void> {
    if (!selectedPal || appState.network.status !== "online" || chatBusy) return;
    const palId = selectedPal.palId;
    const path = await action(() => open({ multiple: false, directory: false }));
    if (typeof path !== "string") return;

    chatBusy = true;
    try {
      const message = await action(() => commands.sendFileAttachment(palId, path));
      if (!message) return;
      if (appState.selectedPalId === palId && !appState.messages.some((item) => item.id === message.id)) {
        appState.messages = [...appState.messages, message];
        await tick();
        if (chatList) chatList.scrollTop = chatList.scrollHeight;
      }
      await Promise.all([refreshTransfers(), refreshPals()]);
    } finally {
      chatBusy = false;
    }
  }

  async function sendMediaFile(file: File): Promise<void> {
    if (!selectedPal || appState.network.status !== "online" || chatBusy) return;
    if (!["image/jpeg", "image/png", "image/gif", "image/webp"].includes(file.type)) {
      showError(new Error("Paste JPEG, PNG, GIF, or WebP images. Use Attach to send other files."));
      return;
    }
    if (file.size > 16 * 1024 * 1024) {
      showError(new Error("Pasted media must be 16 MiB or smaller. Use Attach to send larger files."));
      return;
    }

    const palId = selectedPal.palId;
    chatBusy = true;
    try {
      const bitmap = await createImageBitmap(file);
      const width = bitmap.width;
      const height = bitmap.height;
      if (width * height > 40_000_000) {
        bitmap.close();
        throw new Error("Images must be 40 megapixels or smaller.");
      }
      let scale = Math.min(1, 320 / Math.max(width, height));
      let quality = 0.78;
      let preview: Blob | null = null;
      try {
        for (let attempt = 0; attempt < 5; attempt += 1) {
          const canvas = document.createElement("canvas");
          canvas.width = Math.max(1, Math.round(width * scale));
          canvas.height = Math.max(1, Math.round(height * scale));
          const context = canvas.getContext("2d");
          if (!context) throw new Error("Could not prepare the image preview.");
          context.drawImage(bitmap, 0, 0, canvas.width, canvas.height);
          preview = await new Promise<Blob | null>((resolve) =>
            canvas.toBlob(resolve, "image/webp", quality)
          );
          if (preview?.type === "image/webp" && preview.size <= 48 * 1024) break;
          scale *= 0.8;
          quality *= 0.85;
        }
      } finally {
        bitmap.close();
      }
      if (preview?.type !== "image/webp" || preview.size > 48 * 1024) preview = null;
      const bytes = Array.from(new Uint8Array(await file.arrayBuffer()));
      const previewBytes = preview
        ? Array.from(new Uint8Array(await preview.arrayBuffer()))
        : null;
      const message = await action(() => commands.sendChatMedia(
        palId,
        file.name || `image-${Date.now()}.${file.type.split("/")[1] || "png"}`,
        file.type,
        bytes,
        width,
        height,
        previewBytes
      ));
      if (!message) return;
      if (appState.selectedPalId === palId && !appState.messages.some((item) => item.id === message.id)) {
        appState.messages = [...appState.messages, message];
        await tick();
        if (chatList) chatList.scrollTop = chatList.scrollHeight;
      }
      await Promise.all([refreshTransfers(), refreshPals()]);
    } catch (error) {
      showError(error);
    } finally {
      chatBusy = false;
    }
  }

  function handlePaste(event: ClipboardEvent): void {
    const image = Array.from(event.clipboardData?.items ?? [])
      .find((item) => item.kind === "file" && item.type.startsWith("image/"));
    const file = image?.getAsFile();
    if (!file) return;
    event.preventDefault();
    void sendMediaFile(file);
  }

  async function sendDroppedFiles(paths: string[]): Promise<void> {
    if (!selectedPal || appState.network.status !== "online" || chatBusy) return;
    const palId = selectedPal.palId;
    chatBusy = true;
    try {
      for (const path of paths) {
        const message = await action(() => commands.sendFileAttachment(palId, path));
        if (message && appState.selectedPalId === palId &&
            !appState.messages.some((item) => item.id === message.id)) {
          appState.messages = [...appState.messages, message];
        }
      }
      await Promise.all([refreshTransfers(), refreshPals()]);
      await tick();
      if (chatList) chatList.scrollTop = chatList.scrollHeight;
    } finally {
      chatBusy = false;
    }
  }

  async function downloadChatAttachment(message: ChatMessage): Promise<void> {
    if (!message.attachment || message.direction !== "incoming") return;
    const destination = await action(() => open({ multiple: false, directory: true }));
    if (typeof destination !== "string") return;
    await action(async () => {
      await commands.startChatAttachmentDownload(message.palId, message.id, destination);
      await refreshTransfers();
    });
  }

  function attachmentTransfer(message: ChatMessage): Transfer | undefined {
    const attachment = message.attachment;
    if (!attachment) return undefined;
    return appState.transfers.find((transfer) =>
      transfer.offerId === attachment.grantId && transfer.fromPalId === message.palId);
  }

  function attachmentPreview(attachment: NonNullable<ChatMessage["attachment"]>): string | null {
    if (!attachment.previewBytes?.length) return null;
    let url = previewUrls.get(attachment.grantId);
    if (!url) {
      url = URL.createObjectURL(new Blob(
        [Uint8Array.from(attachment.previewBytes)],
        { type: "image/webp" }
      ));
      previewUrls.set(attachment.grantId, url);
    }
    return url;
  }

  async function openMediaViewer(message: ChatMessage): Promise<void> {
    const attachment = message.attachment;
    if (!attachment || !attachment.mediaType.startsWith("image/")) return;
    mediaShareTarget = "";
    mediaDownloadStarted = false;
    closeMediaViewer();
    const preview = attachmentPreview(attachment);
    mediaViewer = { message, src: preview ?? "", cached: false };
    if (isBrowserPreview) return;
    if (message.direction === "outgoing") {
      const bytes = await action(() =>
        commands.readOutgoingChatMedia(message.palId, message.id)
      );
      if (bytes?.length && mediaViewer?.message.id === message.id) {
        setFullMediaSource(message, bytes);
      }
    } else {
      const bytes = await action(() =>
        commands.readIncomingChatMedia(message.palId, message.id)
      );
      if (bytes?.length && mediaViewer?.message.id === message.id) {
        setFullMediaSource(message, bytes);
      } else if (await action(() =>
        commands.hasCachedChatAttachment(message.palId, message.id)
      )) {
        if (mediaViewer?.message.id === message.id) {
          mediaViewer = { message, src: mediaViewer.src, cached: true };
        }
      }
    }
  }

  function setFullMediaSource(message: ChatMessage, bytes: number[]): void {
    if (mediaViewer?.message.id !== message.id || !message.attachment) return;
    const oldUrl = fullMediaUrls.get(message.id);
    if (oldUrl) URL.revokeObjectURL(oldUrl);
    const url = URL.createObjectURL(new Blob(
      [Uint8Array.from(bytes)],
      { type: message.attachment.mediaType }
    ));
    fullMediaUrls.set(message.id, url);
    mediaViewer = { message, src: url, cached: true };
  }

  function closeMediaViewer(): void {
    if (mediaViewer) {
      const fullUrl = fullMediaUrls.get(mediaViewer.message.id);
      if (fullUrl) {
        URL.revokeObjectURL(fullUrl);
        fullMediaUrls.delete(mediaViewer.message.id);
      }
    }
    mediaViewer = null;
  }

  async function downloadViewerMedia(): Promise<void> {
    const message = mediaViewer?.message;
    if (!message || message.direction !== "incoming" || mediaDownloadStarted) return;
    mediaDownloadStarted = true;
    const transferId = await action(() =>
      commands.downloadChatMediaToCache(message.palId, message.id)
    );
    if (transferId === undefined) {
      mediaDownloadStarted = false;
      return;
    }
    await action(refreshTransfers);
  }

  async function saveViewedAttachment(): Promise<void> {
    if (!mediaViewer?.cached || mediaViewer.message.direction !== "incoming") return;
    const message = mediaViewer.message;
    const attachment = message.attachment;
    if (!attachment) return;
    const destination = await action(() => save({ defaultPath: attachment.name }));
    if (!destination) return;
    const result = await action(() =>
      commands.saveChatAttachment(message.palId, message.id, destination)
    );
    if (result !== undefined && result !== null) await action(refreshTransfers);
    closeMediaViewer();
  }

  async function shareViewedAttachment(): Promise<void> {
    if (!mediaViewer?.cached || mediaViewer.message.direction !== "incoming") return;
    const sourceMessage = mediaViewer.message;
    const targetPalId = mediaShareTarget || appState.pals.find(
      (pal) => pal.palId !== sourceMessage.palId
    )?.palId;
    if (!targetPalId) {
      showError(new Error("Add another Pal before sharing this image."));
      return;
    }
    const sourcePalId = sourceMessage.palId;
    const message = await action(() =>
      commands.shareChatAttachment(sourcePalId, sourceMessage.id, targetPalId)
    );
    if (message && appState.selectedPalId === targetPalId &&
        !appState.messages.some((item) => item.id === message.id)) {
      appState.messages = [...appState.messages, message];
    }
    if (message) {
      await Promise.all([refreshTransfers(), refreshPals()]);
      closeMediaViewer();
    }
  }

  function palName(palId: string): string {
    return appState.pals.find((pal) => pal.palId === palId)?.displayName ?? "Removed Pal";
  }

  function composerKeydown(event: KeyboardEvent): void {
    if (event.key === "Enter" && event.shiftKey) return;
    if (event.key === "Enter") {
      event.preventDefault();
      void sendMessage();
    }
  }

  async function openPalsPage(): Promise<void> {
    appState.page = "pals";
    appState.meetingBadgeIds = [];
    if (isBrowserPreview) return;
    await action(async () => {
      await refreshPals();
      await refreshMeetings();
    });
  }

  async function openTransfersPage(): Promise<void> {
    appState.page = "transfers";
    if (isBrowserPreview) return;
    await action(refreshTransfers);
  }

  async function openSettings(tab: typeof appState.settingsTab = "profile"): Promise<void> {
    appState.page = "settings";
    appState.settingsTab = tab;
    if (tab === "network" && !isBrowserPreview) {
      await action(async () => {
        const config = await commands.getConfig();
        port = String(config.network.preferred_port);
        savedPort = config.network.preferred_port;
      });
    }
  }

  async function createTicket(): Promise<void> {
    const ticket = await action(() =>
      commands.createInviteTicket(ticketLabel.trim() || "Pal2Pal invite", ticketUses, ticketTtl * 3600)
    );
    if (ticket) {
      appState.tickets = [ticket, ...appState.tickets];
      ticketLabel = "";
    }
  }

  async function openPastedInvite(): Promise<void> {
    const opened = await action(() => commands.openInvite(inviteTicket.trim()));
    if (opened) {
      appState.openedInvite = opened;
      openInviteResult = "";
    }
  }

  async function acceptOpenedInvite(): Promise<void> {
    if (!appState.openedInvite) return;
    const invitedName = appState.openedInvite.profile.display_name;
    const requestId = await action(() => commands.acceptInvite(appState.openedInvite!.handle));
    if (requestId) {
      appState.openedInvite = null;
      inviteTicket = "";
      openInviteResult = `Meeting request sent to ${invitedName}.`;
      await refreshPals();
    }
  }

  async function acceptRequest(requestId: string): Promise<void> {
    await action(async () => {
      const request = appState.requests.find((item) => item.requestId === requestId);
      const palId = await commands.acceptMeetingRequest(requestId);
      if (palId && request) {
        addPalImmediately(
          palId,
          request.inviteeProfile.display_name,
          request.inviteeProfile.about_me,
          request.inviteeProfile.created_at
        );
      }
      await refreshMeetings();
      await refreshPals();
    });
  }

  async function removePal(palId: string): Promise<void> {
    const removed = await commands.removePal(palId);
    if (removed) {
      appState.pals = appState.pals.filter((pal) => pal.palId !== palId);
      if (appState.selectedPalId === palId) appState.selectedPalId = null;
    }
    await refreshPals();
  }

  async function declineRequest(requestId: string): Promise<void> {
    await action(async () => {
      await commands.declineMeetingRequest(requestId);
      await refreshMeetings();
    });
  }

  async function copyTicket(ticket: string): Promise<void> {
    await action(async () => {
      await navigator.clipboard.writeText(ticket);
      appState.notice = "Ticket copied.";
    });
  }

  async function savePorts(): Promise<void> {
    if (portError !== null) return;
    await persistPreferredPort(Number(port), "Network settings saved.");
  }

  async function resetPreferredPort(): Promise<void> {
    await persistPreferredPort(DEFAULT_PREFERRED_PORT, "Network port reset to its default.");
  }

  async function persistPreferredPort(value: number, successMessage: string): Promise<void> {
    if (isBrowserPreview) {
      port = String(value);
      savedPort = value;
      appState.notice = "Preview only — network settings were not changed.";
      return;
    }
    await action(async () => {
      await commands.setPreferredPort(value);
      port = String(value);
      savedPort = value;
      appState.notice = successMessage;
    });
  }

  async function closeApp(): Promise<void> {
    if (isBrowserPreview) {
      appState.notice = "The browser preview has no desktop window to close.";
      return;
    }
    await action(() => getCurrentWindow().close());
  }

  async function minimizeWindow(): Promise<void> {
    if (isBrowserPreview) {
      appState.notice = "The browser preview has no desktop window to minimize.";
      return;
    }
    await action(() => getCurrentWindow().minimize());
  }

  async function toggleMaximizeWindow(): Promise<void> {
    if (isBrowserPreview) {
      appState.notice = "The browser preview has no desktop window to resize.";
      return;
    }
    await action(() => getCurrentWindow().toggleMaximize());
  }

  async function startWindowDrag(event: MouseEvent): Promise<void> {
    if (isBrowserPreview || event.button !== 0 || !(event.target instanceof Element) ||
      !event.target.closest(".window-titlebar") || event.target.closest(".window-controls")) return;
    await action(() => getCurrentWindow().startDragging());
  }

  function activeDownloadFor(palId: string) {
    return appState.transfers.find((transfer) =>
      transfer.fromPalId === palId && ["starting", "downloading", "saving"].includes(transfer.status));
  }

  function handleFocus(): void {
    focused = true;
    void markReadIfVisible();
  }

  function handleBlur(): void {
    focused = false;
  }

  onMount(() => {
    document.addEventListener("click", toggleSpoiler);
    document.addEventListener("keydown", toggleSpoiler);
    const systemTheme = window.matchMedia("(prefers-color-scheme: light)");
    const updateSystemTheme = () => {
      if (theme === "system" && !isBrowserPreview) {
        void action(() => applyNativeWindowTheme("system"));
      }
    };
    systemTheme.addEventListener("change", updateSystemTheme);
    if (!isBrowserPreview) {
      void action(() => applyNativeWindowTheme(theme));
    }
    document.documentElement.style.removeProperty("background-color");
    const onFocus = () => handleFocus();
    const onBlur = () => handleBlur();
    window.addEventListener("focus", onFocus);
    window.addEventListener("blur", onBlur);
    let disposed = false;
    void (async () => {
      try {
        if (isBrowserPreview) {
          await boot();
          return;
        }
        eventUnlisteners = await Promise.all([
          events.chat((event) => void handleChatEvent(event).catch(showError)),
          events.chatLagged(() => void handleChatLag().catch(showError)),
          events.meeting(() => void action(refreshMeetings)),
          events.meetingLagged(() => void action(refreshMeetings)),
          events.networkStatus((status) => {
            appState.network = status;
            if (status.status === "online") void action(refreshMeetings);
          })
        ]);
        if (isTauri()) {
         const unlistenDrop = await getCurrentWebview().onDragDropEvent((event) => {
           if (event.payload.type === "drop" && appState.page === "chat" &&
               selectedPal && event.payload.paths.length) {
             void sendDroppedFiles(event.payload.paths).catch(showError);
           }
         });
         if (disposed) unlistenDrop();
         else eventUnlisteners.push(unlistenDrop);
        }
        if (!disposed) await boot();
      } catch (error) {
        showError(error);
        appState.phase = "error";
        appState.error = appState.notice;
      }
    })();
    return () => {
      disposed = true;
      window.removeEventListener("focus", onFocus);
      window.removeEventListener("blur", onBlur);
      systemTheme.removeEventListener("change", updateSystemTheme);
      document.removeEventListener("click", toggleSpoiler);
      document.removeEventListener("keydown", toggleSpoiler);
      eventUnlisteners.forEach((unlisten) => unlisten());
      previewUrls.forEach((url) => URL.revokeObjectURL(url));
      fullMediaUrls.forEach((url) => URL.revokeObjectURL(url));
    };
  });
</script>

<svelte:head>
  <title>Pal2Pal</title>
</svelte:head>

<svelte:window
  onmousedown={startWindowDrag}
  onkeydown={(event) => { if (event.key === "Escape") closeMediaViewer(); }}
/>

<div class="window-shell">
  <header class="window-titlebar">
    <div class="titlebar-brand">
      <span class="brand-mark">P</span><span>Pal2Pal</span><span class="brand-dot"></span>
    </div>
    <div class="window-controls">
      <button class="window-control" aria-label="Minimize window" title="Minimize" onclick={() => void minimizeWindow()}>−</button>
      <button class="window-control" aria-label="Maximize or restore window" title="Maximize or restore" onclick={() => void toggleMaximizeWindow()}>□</button>
      <button class="window-control close" aria-label="Close Pal2Pal" title="Close" onclick={() => void closeApp()}>×</button>
    </div>
  </header>
  <div class="window-content">
{#if appState.phase === "booting"}
  <main class="boot-screen"><div class="brand-mark">P</div><span>Opening your local workspace…</span></main>
{:else if appState.phase === "onboarding"}
  <main class="onboarding">
    <div class="onboarding-card">
      <div class="brand-mark large">P</div>
      <p class="eyebrow">A little closer, wherever you are</p>
      <h1>Welcome to Pal2Pal!</h1>
      <p class="muted intro">A private place to chat and share files with your Pals. Your messages and files stay yours.</p>
      <form autocomplete="off" onsubmit={(event) => { event.preventDefault(); void createIdentity(); }}>
        <label for="display-name">What should your Pals call you?</label>
        <input id="display-name" name="pal2pal-display-name" bind:value={displayName} maxlength="32" placeholder="Choose a display name" autocomplete="new-password" />
        <p class="hint">It can be anything — you don't need to use your real name.</p>
        {#if onboardingError}<p class="field-error" role="alert">{onboardingError}</p>{/if}
        <button class:wiggle class="primary wide" type="submit">Get started <span aria-hidden="true">→</span></button>
      </form>
    </div>
  </main>
{:else if appState.phase === "error"}
  <main class="error-screen">
    <div class="error-card">
      <div class="brand-mark large">!</div>
      <p class="eyebrow">Local workspace unavailable</p>
      <h1>We couldn't open Pal2Pal</h1>
      <p class="muted">{appState.error}</p>
      <button class="primary" onclick={() => void boot()}>Try again</button>
    </div>
  </main>
{:else}
  <div class="app-shell">
    <aside class="sidebar">
      <nav class="primary-nav" aria-label="Main navigation">
        <button class:active={appState.page === "settings"} onclick={() => void openSettings("profile")}><span class="nav-icon">⚙</span>Settings</button>
        <button class:active={appState.page === "transfers"} onclick={() => void openTransfersPage()}><span class="nav-icon">⇅</span>Transfers</button>
        <button class:active={appState.page === "pals"} onclick={() => void openPalsPage()}><span class="nav-icon">♧</span>Pals / Meetings{#if meetingCount}<span class="count-badge">{meetingCount}</span>{/if}</button>
      </nav>

      <div class="section-title"><span>RECENT PALS</span></div>
      <label class="search-wrap"><span aria-hidden="true">⌕</span><input aria-label="Search Pals" bind:value={appState.search} placeholder="Search Pals" /></label>
      <div class="pal-list">
        {#each filteredPals as pal (pal.palId)}
          {@const activeDownload = activeDownloadFor(pal.palId)}
          <button class="pal-row" class:selected={appState.selectedPalId === pal.palId && appState.page === "chat"} onclick={() => void selectPal(pal.palId)}>
            <span class="avatar small">{pal.displayName.slice(0, 1).toUpperCase()}</span>
            <span class="pal-row-copy">
              <span class="pal-name">{pal.displayName}</span>
              <span class="pal-preview">
                {#if activeDownload}
                  <span class="download-preview">↓ {activeDownload.name} · {activeDownload.status}</span>
                {:else}
                  {pal.lastMessageDirection === "outgoing" ? "You: " : ""}{pal.lastMessagePreview ?? pal.aboutMe ?? ""}
                {/if}
              </span>
            </span>
            <span class="pal-row-meta">{#if pal.unreadCount}<span class="unread-badge">{pal.unreadCount > 99 ? "99+" : pal.unreadCount}</span>{:else}<span class="pal-time">{formatRecentDate(pal.lastMessageAt)}</span>{/if}</span>
          </button>
        {:else}
          <p class="sidebar-empty">{appState.search ? "No Pals match your search." : "Your Pals will appear here."}</p>
        {/each}
      </div>

      <div class="local-panel">
        <div class="local-control-row">
          <button class="local-profile" onclick={() => void openSettings("profile")} aria-label="Open your profile settings">
            <span class="avatar local-avatar">{appState.snapshot?.profile.display_name.slice(0, 1).toUpperCase()}</span>
            <span class="local-name">{appState.snapshot?.profile.display_name}</span>
          </button>
          <button class="connection-toggle" class:online={appState.network.status === "online"} onclick={() => void toggleNetwork()} disabled={isBrowserPreview || appState.network.status === "starting"}>
            <span class="status-dot" class:online={appState.network.status === "online"}></span>{networkLabel}
          </button>
          <button class="icon-button power" aria-label="Exit Pal2Pal" title="Exit Pal2Pal" onclick={() => void closeApp()}>⏻</button>
        </div>
      </div>
    </aside>

    <main class="workspace">
      {#if appState.notice || appState.network.error}
        <div class:warning={!!appState.network.error} class="notice" role="status">
          <span>{appState.notice || appState.network.error}</span>
          {#if appState.network.status === "offline" && appState.network.error}<button class="text-button" onclick={() => void toggleNetwork()}>Retry</button>{/if}
          <button class="dismiss" aria-label="Dismiss" onclick={() => { appState.notice = ""; appState.network.error = null; }}>×</button>
        </div>
      {/if}

      {#if appState.page === "chat"}
        {#if selectedPal}
          <div class="chat-layout">
            <section class="conversation">
              <header class="chat-header">
                <span class="avatar">{selectedPal.displayName.slice(0, 1).toUpperCase()}</span>
                <div class="chat-title"><h1>{selectedPal.displayName}</h1><p><span class="status-dot" class:online={appState.network.status === "online"}></span>{selectedChatStatus}</p></div>
                <button class="icon-button mobile-info" aria-label="Pal details">ⓘ</button>
              </header>
              <div class="messages" bind:this={chatList} onscroll={() => { if (chatList && chatList.scrollTop < 50) void loadOlderMessages(); }}>
                {#if appState.loadingOlder}<p class="history-loading">Loading older messages…</p>{/if}
                {#if !appState.messages.length}<div class="empty-chat"><span class="empty-illustration">✳</span><h2>Say hello to {selectedPal.displayName}</h2><p>Your conversation history will stay on this device.</p></div>{/if}
                {#each appState.messages as message (message.id)}
                  <div class="message-line" class:outgoing={message.direction === "outgoing"}>
                    <div class="message-bubble" class:mine={message.direction === "outgoing"}>
                      {#if message.attachment}
                        {@const download = attachmentTransfer(message)}
                        {@const preview = message.attachment.mediaType.startsWith("image/") ? attachmentPreview(message.attachment) : null}
                        {#if preview}
                          <button class="media-preview" aria-label={`View ${message.attachment.name}`} onclick={() => void openMediaViewer(message)}>
                            <img src={preview} alt={message.attachment.name} loading="lazy" />
                          </button>
                        {/if}
                        <div class="attachment-card">
                          <span class="attachment-symbol">↧</span>
                          <div class="attachment-copy"><strong>{message.attachment.name}</strong><small>{formatBytes(message.attachment.size)}{message.attachment.width && message.attachment.height ? ` · ${message.attachment.width} × ${message.attachment.height}` : ""}</small></div>
                          {#if message.direction === "incoming"}
                            {#if download?.status === "completed"}
                              <span class="attachment-state">Downloaded</span>
                            {:else}
                              <button class="secondary compact" disabled={!!download && ["starting", "downloading", "saving"].includes(download.status)} onclick={() => void downloadChatAttachment(message)}>
                                {download && ["starting", "downloading", "saving"].includes(download.status) ? download.status : download?.status === "failed" ? "Try again" : "Download"}
                              </button>
                            {/if}
                          {/if}
                        </div>
                      {/if}
                      {#if message.body}{@html inlineMarkdown(message.body)}{/if}
                    </div>
                    <div class="message-meta">
                      <time>{formatMessageDate(message.createdAt)}</time>
                      {#if message.direction === "outgoing"}
                        <span>{messageStatus(message)}</span>
                        {#if message.status === "failed"}<button class="retry-button" onclick={() => void action(() => commands.retryChatMessage(message.palId, message.id))}>Retry</button>{/if}
                      {/if}
                    </div>
                    {#if message.failureReason}<p class="failure-reason">{message.failureReason}</p>{/if}
                  </div>
                {/each}
              </div>
              <form class="composer" onsubmit={(event) => { event.preventDefault(); void sendMessage(); }}>
                <textarea bind:this={composerInput} bind:value={composer} onpaste={handlePaste} oninput={resizeComposer} onkeydown={composerKeydown} placeholder={appState.network.status === "online" ? "Write a message…" : "Go online to send a message"} aria-label="Message" disabled={appState.network.status !== "online"} rows="1"></textarea>
                <div class="composer-actions">
                  <button class="icon-button attach" type="button" aria-label="Attach a file" title="Attach a file" disabled={appState.network.status !== "online" || chatBusy} onclick={() => void sendFileAttachment()}>＋</button>
                  <button class="send-button" type="submit" disabled={appState.network.status !== "online" || !composer.trim() || chatBusy} aria-label="Send message">↑</button>
                </div>
              </form>
            </section>
            <aside class="context-panel">
              <div class="context-profile"><span class="avatar large-avatar">{selectedPal.displayName.slice(0, 1).toUpperCase()}</span><h2>{selectedPal.displayName}</h2><p class="about-markdown">{@html inlineMarkdown(selectedPal.aboutMe || "No profile description yet.")}</p></div>
              <div class="context-section"><h3>Transfer history</h3><div class="placeholder-line"></div><p class="muted small-text">Nothing to show yet</p></div>
              <div class="context-section"><h3>Shared media</h3><div class="media-placeholder">Media will appear here</div></div>
            </aside>
          </div>
        {:else}
          <div class="welcome-empty">
            <span class="empty-illustration">✳</span><h1>Your people, in one place.</h1><p>Add a Pal to start a private conversation and share files.</p>
            <button class="primary" onclick={() => void openPalsPage()}>Find your Pals</button>
          </div>
        {/if}
      {:else if appState.page === "pals"}
        <section class="page-content">
          <header class="page-header"><div><p class="eyebrow">YOUR CIRCLE</p><h1>Pals & meetings</h1><p class="muted">Manage your Pals and invite people to connect.</p></div></header>
          <div class="pals-columns">
            <section class="card roster-card"><div class="card-heading"><h2>Your Pals</h2><span class="muted">{appState.pals.length}</span></div>
              {#each [...appState.pals].sort((a, b) => a.displayName.localeCompare(b.displayName)) as pal (pal.palId)}
                <div class="roster-row"><span class="avatar small">{pal.displayName.slice(0, 1).toUpperCase()}</span><div class="roster-copy"><strong>{pal.displayName}</strong><span class="about-markdown">{@html inlineMarkdown(pal.aboutMe || "No profile description")}</span></div><button class="secondary small-button" onclick={() => void selectPal(pal.palId)}>Chat</button><button class="icon-button subtle-danger" disabled={appState.network.status !== "online"} aria-label={`Remove ${pal.displayName}`} onclick={() => void action(() => removePal(pal.palId))}>×</button></div>
              {:else}<div class="empty-card"><span class="avatar empty-avatar">+</span><h3>No Pals yet</h3><p>Create an invite or enter a ticket below to add someone.</p></div>{/each}
            </section>
            <section class="card meetings-card"><div class="card-heading"><h2>Meeting requests</h2>{#if meetingCount}<span class="count-badge">{meetingCount}</span>{/if}</div>
              {#if appState.network.status !== "online" && !isBrowserPreview}<p class="muted">Go online to view or respond to meeting requests.</p>
              {:else if appState.requests.length}
                {#each appState.requests as request (request.requestId)}
                  <div class="request-row"><span class="avatar small">{request.inviteeProfile.display_name.slice(0, 1).toUpperCase()}</span><div class="roster-copy"><strong>{request.inviteeProfile.display_name}</strong><span>Invited with “{request.ticketLabel}”</span><span class="about-markdown">{@html inlineMarkdown(request.inviteeProfile.about_me)}</span></div><button class="primary compact" disabled={isBrowserPreview} onclick={() => void acceptRequest(request.requestId)}>Accept</button><button class="secondary compact" disabled={isBrowserPreview} onclick={() => void declineRequest(request.requestId)}>Decline</button></div>
                {/each}
              {:else}<p class="muted">No pending meeting requests.</p>{/if}
            </section>
            <section class="card invite-card"><div class="card-heading"><h2>Create an invite</h2></div><p class="muted">Share a one-time ticket with someone you want to add.</p>
              <div class="inline-form"><input bind:value={ticketLabel} placeholder="Invite label" aria-label="Invite label" /><label class="field-compact">Uses<input type="number" min="1" max="100" bind:value={ticketUses} /></label><label class="field-compact">Hours<input type="number" min="1" max="720" bind:value={ticketTtl} /></label><button class="primary compact" disabled={appState.network.status !== "online"} onclick={() => void createTicket()}>Create</button></div>
              {#each appState.tickets as ticket (ticket.ticketId)}
                <div class="ticket-row"><div><strong>{ticket.label}</strong><p>{ticket.usesConsumed}/{ticket.usesTotal} uses · {ticket.expired ? "Expired" : ticket.closed ? "Closed" : "Available"}</p></div>{#if ticket.ticket}<button class="secondary compact" onclick={() => void copyTicket(ticket.ticket!)}>Copy</button>{/if}{#if !ticket.closed}<button class="icon-button subtle-danger" disabled={appState.network.status !== "online"} aria-label="Cancel invite" onclick={() => void action(async () => { await commands.cancelInviteTicket(ticket.ticketId); await refreshMeetings(); })}>×</button>{/if}</div>
              {/each}
            </section>
            <section class="card join-card"><div class="card-heading"><h2>Join an invite</h2></div><p class="muted">Paste a ticket from a Pal to preview their profile.</p><div class="join-form"><input bind:value={inviteTicket} placeholder="Paste invite ticket" aria-label="Invite ticket" /><button class="secondary" disabled={appState.network.status !== "online" || !inviteTicket.trim()} onclick={() => void openPastedInvite()}>Preview</button></div>
              {#if appState.openedInvite}<div class="profile-preview"><span class="avatar small">{appState.openedInvite.profile.display_name.slice(0, 1).toUpperCase()}</span><div class="roster-copy"><strong>{appState.openedInvite.profile.display_name}</strong><span class="about-markdown">{@html inlineMarkdown(appState.openedInvite.profile.about_me || "No profile description")}</span></div><button class="primary compact" onclick={() => void acceptOpenedInvite()}>Add Pal</button><button class="secondary compact" onclick={() => void action(async () => { await commands.declineInvite(appState.openedInvite!.handle); appState.openedInvite = null; })}>Decline</button></div>{/if}
              {#if openInviteResult}<p class="success-text">{openInviteResult}</p>{/if}
            </section>
          </div>
        </section>
      {:else if appState.page === "transfers"}
        <section class="page-content">
          <header class="page-header"><div><p class="eyebrow">FILE SHARING</p><h1>Transfers</h1><p class="muted">Track downloads and revoke files you've shared from chat.</p></div></header>
          <section class="card transfer-card"><div class="card-heading"><h2>Downloads</h2><button class="icon-button" aria-label="Refresh transfers" onclick={() => void action(refreshTransfers)}>↻</button></div>
            {#each appState.transfers as transfer (transfer.id)}
              {@const value = percent(transfer.done, transfer.size)}
              <div class="transfer-row"><div class="transfer-icon blue">↓</div><div class="transfer-details"><div class="transfer-title"><strong>{transfer.name}</strong><span>{transfer.status}</span></div><p>From {palName(transfer.fromPalId)} · {formatBytes(transfer.done ?? 0)} of {formatBytes(transfer.size)}{#if value !== null} · {value}%{/if}</p>{#if value !== null}<div class="progress-track"><span style={`width:${value}%`}></span></div>{/if}{#if transfer.error}<p class="field-error">{transfer.error}</p>{/if}<small>{transfer.destination} · {transfer.path}{#if transfer.rttMs !== null} · {Math.round(transfer.rttMs)} ms{/if}</small></div><div class="transfer-speed">{transfer.speedBytesPerSec ? formatSpeed(transfer.speedBytesPerSec) : transfer.resumable ? "Paused" : ""}</div></div>
            {:else}<p class="empty-note">Files received in chat will appear here.</p>{/each}
          </section>
          <section class="card transfer-card"><div class="card-heading"><h2>Shared offers</h2></div>
            {#each appState.offers as offer (offer.id)}
              <div class="transfer-row"><div class="transfer-icon green">↑</div><div class="transfer-details"><div class="transfer-title"><strong>{offer.name}</strong><span>{offer.available ? "Available grant" : "Unavailable"}</span></div><p>{formatBytes(offer.size)} · Shared with {offer.recipients.join(", ") || "no current Pal"}</p><small>{offer.path}</small></div><button class="icon-button subtle-danger" disabled={appState.network.status !== "online"} aria-label="Revoke offer" onclick={() => void action(async () => { await commands.revokeFileOffer(offer.id); await refreshTransfers(); })}>×</button></div>
            {:else}<p class="empty-note">Files you attach in chat will appear here.</p>{/each}
          </section>
        </section>
      {:else}
        <section class="page-content settings-page">
          <header class="page-header"><div><p class="eyebrow">PREFERENCES</p><h1>Settings</h1><p class="muted">Your profile and application preferences.</p></div></header>
          <div class="settings-toolbar"><label class="search-wrap settings-search"><span>⌕</span><input bind:value={settingsSearch} placeholder="Search settings" aria-label="Search settings" /></label><label class="advanced-toggle"><input type="checkbox" bind:checked={advancedSettings} /> Advanced settings</label></div>
          <div class="settings-layout">
            <nav class="settings-tabs" aria-label="Settings categories">
              {#each [["profile", "Profile"], ["appearance", "Appearance"], ["network", "Network"], ["backups", "Backups"], ["cache", "Cache"], ["monitor", "Monitor"]] as [key, label]}
                {#if !settingsSearch || label.toLowerCase().includes(settingsSearch.toLowerCase())}
                  <button class:active={appState.settingsTab === key} onclick={() => void openSettings(key as typeof appState.settingsTab)}>{label}</button>
                {/if}
              {/each}
            </nav>
            <section class="card settings-card">
              {#if appState.settingsTab === "profile"}
                <div class="card-heading"><h2>Your profile</h2></div><div class="profile-settings"><span class="avatar large-avatar">{appState.snapshot?.profile.display_name.slice(0, 1).toUpperCase()}</span><div><h3>{appState.snapshot?.profile.display_name}</h3><p class="muted about-markdown">{@html inlineMarkdown(appState.snapshot?.profile.about_me || "No about-me description set.")}</p></div></div><p class="muted">Profile customization will be available in a future update.</p>
              {:else if appState.settingsTab === "appearance"}
                <div class="card-heading"><h2>Appearance</h2></div>
                <div class="appearance-fields">
                  <div class="theme-field">
                    <div class="setting-title"><label for="theme-setting">Theme</label>{#if theme !== DEFAULT_THEME}<button class="reset-setting" type="button" aria-label="Reset to default values" title="Reset to default values" onclick={resetTheme}>↶</button>{/if}</div>
                    <select id="theme-setting" value={theme} onchange={updateTheme}><option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option></select>
                  </div>
                  <div class="theme-field">
                    <div class="setting-title"><label for="timezone-setting">Time zone</label>{#if dateTime.timeZone !== DEFAULT_DATE_TIME_PREFERENCES.timeZone}<button class="reset-setting" type="button" aria-label="Reset to default values" title="Reset to default values" onclick={resetTimeZone}>↶</button>{/if}</div>
                    <select id="timezone-setting" value={dateTime.timeZone} onchange={updateTimeZone}><option value="system">System ({Intl.DateTimeFormat().resolvedOptions().timeZone})</option>{#each timeZones as zone}<option value={zone}>{zone}</option>{/each}</select>
                  </div>
                  <div class="theme-field">
                    <div class="setting-title"><label for="date-format-setting">Date format</label>{#if dateTime.dateFormat !== DEFAULT_DATE_TIME_PREFERENCES.dateFormat}<button class="reset-setting" type="button" aria-label="Reset to default values" title="Reset to default values" onclick={resetDateFormat}>↶</button>{/if}</div>
                    <select id="date-format-setting" value={dateTime.dateFormat} onchange={updateDateFormat}><option value="system">System format</option><option value="month-first">MM/DD/YYYY</option><option value="day-first">DD/MM/YYYY</option><option value="iso">YYYY-MM-DD</option></select>
                  </div>
                  <div class="theme-field">
                    <div class="setting-title"><label for="hour-format-setting">Hour format</label>{#if dateTime.hourFormat !== DEFAULT_DATE_TIME_PREFERENCES.hourFormat}<button class="reset-setting" type="button" aria-label="Reset to default values" title="Reset to default values" onclick={resetHourFormat}>↶</button>{/if}</div>
                    <select id="hour-format-setting" value={dateTime.hourFormat} onchange={updateHourFormat}><option value="system">System format</option><option value="12">12-hour</option><option value="24">24-hour</option></select>
                  </div>
                </div>
                <p class="muted appearance-note">System settings follow your device’s locale and time zone. Your choices are saved on this device.</p>
              {:else if appState.settingsTab === "network"}
                <div class="card-heading"><h2>Network</h2></div><p class="muted">Choose a preferred port for your local endpoint. It is used for both IPv4 and IPv6. Set it to 0 to let the operating system choose.</p>
                <div class="port-fields">
                  <div class="port-setting">
                    <div class="setting-title"><label for="preferred-port">Preferred port</label>{#if savedPort !== DEFAULT_PREFERRED_PORT || port !== String(DEFAULT_PREFERRED_PORT)}<button class="reset-setting" type="button" aria-label="Reset to default values" title="Reset to default values" onclick={() => void resetPreferredPort()}>↶</button>{/if}</div>
                    <input id="preferred-port" type="text" inputmode="numeric" pattern="[0-9][0-9]?[0-9]?[0-9]?[0-9]?" bind:value={port} aria-invalid={portError !== null} aria-describedby={portError ? "preferred-port-error" : undefined} />
                    {#if portError}<p id="preferred-port-error" class="field-error" role="alert">{portError}</p>{/if}
                  </div>
                </div>
                {#if advancedSettings}<div class="advanced-note"><strong>Advanced</strong><p>Automatic port selection uses the operating system's available port. Changes apply when the endpoint next starts.</p></div>{/if}
                <button class="primary" disabled={portError !== null} onclick={() => void savePorts()}>Save settings</button>
              {:else}
                <div class="card-heading"><h2>{appState.settingsTab === "backups" ? "Backups" : appState.settingsTab === "cache" ? "Cache management" : "Monitor console"}</h2></div><div class="coming-soon"><span>✦</span><h3>Coming later</h3><p class="muted">This space is ready for future Pal2Pal features.</p></div>
              {/if}
            </section>
          </div>
        </section>
      {/if}
    </main>
  {#if mediaViewer}
    <div class="media-viewer-backdrop" role="presentation" onclick={(event) => { if (event.target === event.currentTarget) closeMediaViewer(); }}>
      <dialog open class="media-viewer" aria-label={mediaViewer.message.attachment?.name ?? "Image viewer"}>
        <button class="media-viewer-close" aria-label="Close image viewer" onclick={closeMediaViewer}>×</button>
        {#if mediaViewer.src}
          <img class="media-viewer-image" src={mediaViewer.src} alt={mediaViewer.message.attachment?.name ?? "Shared image"} />
        {:else}
          <p>{mediaViewer.message.direction === "incoming" ? "The full image is not on this device yet." : "Image preview unavailable."}</p>
        {/if}
        <footer class="media-viewer-footer">
          <div class="media-viewer-details">
            <strong>{mediaViewer.message.attachment?.name}</strong>
            <small>{mediaViewer.message.attachment ? formatBytes(mediaViewer.message.attachment.size) : ""}</small>
          </div>
          {#if mediaViewer.message.direction === "incoming"}
            {#if !mediaViewer.cached}
              <button class="secondary compact" disabled={mediaDownloadStarted} onclick={() => void downloadViewerMedia()}>
                {mediaDownloadStarted ? "Downloading…" : "Download original"}
              </button>
            {/if}
            <button class="secondary compact" disabled={!mediaViewer.cached} onclick={() => void saveViewedAttachment()}>Save as…</button>
            <select aria-label="Share image with" bind:value={mediaShareTarget}>
              <option value="">Share with a Pal…</option>
              {#each appState.pals.filter((pal) => pal.palId !== mediaViewer?.message.palId) as pal (pal.palId)}
                <option value={pal.palId}>{pal.displayName}</option>
              {/each}
            </select>
            <button class="primary compact" disabled={!mediaViewer.cached || !mediaShareTarget} onclick={() => void shareViewedAttachment()}>Share</button>
          {/if}
        </footer>
      </dialog>
    </div>
  {/if}
  </div>
{/if}
  </div>
</div>
