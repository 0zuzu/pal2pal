import type { DateTimePreferences } from "./format";

const STORAGE_KEY = "pal2pal-date-time-preferences";
const defaults: DateTimePreferences = {
  timeZone: "system",
  dateFormat: "system",
  hourFormat: "system"
};

type StoredPreferences = Partial<DateTimePreferences>;
type IntlWithTimeZoneList = typeof Intl & {
  supportedValuesOf?: (key: "timeZone") => string[];
};

function isTimeZone(value: string): boolean {
  if (value === "system") return true;
  try {
    new Intl.DateTimeFormat("en-US", { timeZone: value });
    return true;
  } catch {
    return false;
  }
}

export function loadDateTimePreferences(): DateTimePreferences {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (!saved) return { ...defaults };
    const parsed: StoredPreferences = JSON.parse(saved);
    return {
      timeZone: typeof parsed.timeZone === "string" && isTimeZone(parsed.timeZone)
        ? parsed.timeZone
        : defaults.timeZone,
      dateFormat: parsed.dateFormat === "month-first" || parsed.dateFormat === "day-first" || parsed.dateFormat === "iso"
        ? parsed.dateFormat
        : defaults.dateFormat,
      hourFormat: parsed.hourFormat === "12" || parsed.hourFormat === "24"
        ? parsed.hourFormat
        : defaults.hourFormat
    };
  } catch {
    return { ...defaults };
  }
}

export function availableTimeZones(): string[] {
  const intl = Intl as IntlWithTimeZoneList;
  const zones = intl.supportedValuesOf?.("timeZone") ?? [];
  const systemZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  return [...new Set(["UTC", systemZone, ...zones])].sort((a, b) => a.localeCompare(b));
}

export function saveDateTimePreferences(preferences: DateTimePreferences): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(preferences));
}
