export function formatBytes(value: number): string {
  if (!Number.isFinite(value) || value < 0) return "—";
  if (value < 1000) return `${value} B`;
  const units = ["kB", "MB", "GB", "TB"];
  let amount = value / 1000;
  let unit = 0;
  while (amount >= 1000 && unit < units.length - 1) {
    amount /= 1000;
    unit += 1;
  }
  return `${amount.toFixed(amount < 10 ? 1 : 0)} ${units[unit]}`;
}

export function formatSpeed(value: number): string {
  return `${formatBytes(value)}/s`;
}

export type DateTimePreferences = {
  timeZone: string;
  dateFormat: "system" | "month-first" | "day-first" | "iso";
  hourFormat: "system" | "12" | "24";
};

const systemDateTime: DateTimePreferences = {
  timeZone: "system",
  dateFormat: "system",
  hourFormat: "system"
};

function toDate(timestamp: number): Date | null {
  if (!Number.isFinite(timestamp)) return null;
  // Chat timestamps are milliseconds; profile and invite timestamps are seconds.
  const milliseconds = Math.abs(timestamp) < 100_000_000_000 ? timestamp * 1000 : timestamp;
  if (!Number.isFinite(milliseconds) || Math.abs(milliseconds) > 8_640_000_000_000_000) return null;
  return new Date(milliseconds);
}

function resolvedTimeZone(timeZone: string): string | undefined {
  return timeZone === "system" ? undefined : timeZone;
}

function datePart(date: Date, preferences: DateTimePreferences): string {
  const timeZone = resolvedTimeZone(preferences.timeZone);
  if (preferences.dateFormat === "system") {
    return new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone }).format(date);
  }
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone,
    calendar: "gregory",
    numberingSystem: "latn",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(date);
  const part = (type: Intl.DateTimeFormatPartTypes) =>
    parts.find((item) => item.type === type)?.value ?? "";
  if (preferences.dateFormat === "iso") {
    return `${part("year")}-${part("month")}-${part("day")}`;
  }
  return preferences.dateFormat === "month-first"
    ? `${part("month")}/${part("day")}/${part("year")}`
    : `${part("day")}/${part("month")}/${part("year")}`;
}

export function messageTime(
  unixTimestamp: number,
  preferences: DateTimePreferences = systemDateTime
): string {
  const date = toDate(unixTimestamp);
  if (!date) return "—";
  const hourCycle = preferences.hourFormat === "12" ? "h12" :
    preferences.hourFormat === "24" ? "h23" : undefined;
  const time = new Intl.DateTimeFormat(undefined, {
    timeZone: resolvedTimeZone(preferences.timeZone),
    hour: "numeric",
    minute: "2-digit",
    ...(hourCycle ? { hourCycle } : {})
  }).format(date);
  return `${datePart(date, preferences)} ${time}`;
}

export function relativeTime(
  unixSeconds: number | null,
  preferences: DateTimePreferences = systemDateTime
): string {
  if (unixSeconds === null) return "";
  const date = toDate(unixSeconds);
  if (!date) return "";
  const elapsed = Math.max(0, Date.now() - date.getTime());
  if (elapsed < 60_000) return "now";
  if (elapsed < 3_600_000) return `${Math.floor(elapsed / 60_000)}m`;
  if (elapsed < 86_400_000) return `${Math.floor(elapsed / 3_600_000)}h`;
  if (elapsed < 172_800_000) return "Yesterday";
  return datePart(date, preferences);
}

export function percent(done: number | null, total: number): number | null {
  if (done === null || total <= 0) return null;
  return Math.max(0, Math.min(100, Math.round((done / total) * 100)));
}

const markdownPattern = /\*\*\*(.+?)\*\*\*|__(.+?)__|\*\*(.+?)\*\*|~~(.+?)~~|\|\|(.+?)\|\||`([^`\n]+)`|\*(.+?)\*|_(.+?)_/gs;

function escapeHtml(text: string): string {
  return text.replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[character]!);
}

export function inlineMarkdown(text: string, depth = 0): string {
  if (depth >= 12) return escapeHtml(text).replace(/\r\n?|\n/g, "<br>");
  let html = "";
  let lastIndex = 0;
  for (const match of text.matchAll(markdownPattern)) {
    const index = match.index ?? 0;
    html += escapeHtml(text.slice(lastIndex, index));
    const content = match.slice(1).find((capture) => capture !== undefined) ?? "";
    if (match[1] !== undefined) html += `<strong><em>${inlineMarkdown(content, depth + 1)}</em></strong>`;
    else if (match[2] !== undefined || match[3] !== undefined) html += `<strong>${inlineMarkdown(content, depth + 1)}</strong>`;
    else if (match[4] !== undefined) html += `<del>${inlineMarkdown(content, depth + 1)}</del>`;
    else if (match[5] !== undefined) {
      html += `<span class="spoiler" role="button" tabindex="0" aria-pressed="false" aria-label="Spoiler, press Enter to reveal">${inlineMarkdown(content, depth + 1)}</span>`;
    } else if (match[6] !== undefined) html += `<code>${escapeHtml(content)}</code>`;
    else html += `<em>${inlineMarkdown(content, depth + 1)}</em>`;
    lastIndex = index + match[0].length;
  }
  html += escapeHtml(text.slice(lastIndex));
  return html.replace(/\r\n?|\n/g, "<br>");
}
