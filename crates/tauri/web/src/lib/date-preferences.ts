import type { DateTimePreferences } from "./format";
import { DEFAULT_DATE_TIME_PREFERENCES } from "./settings-defaults";

const STORAGE_KEY = "pal2pal-date-time-preferences";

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
    if (!saved) return { ...DEFAULT_DATE_TIME_PREFERENCES };
    const parsed: StoredPreferences = JSON.parse(saved);
    return {
      timeZone: typeof parsed.timeZone === "string" && isTimeZone(parsed.timeZone)
        ? parsed.timeZone
        : DEFAULT_DATE_TIME_PREFERENCES.timeZone,
      dateFormat: parsed.dateFormat === "month-first" || parsed.dateFormat === "day-first" || parsed.dateFormat === "iso"
        ? parsed.dateFormat
        : DEFAULT_DATE_TIME_PREFERENCES.dateFormat,
      hourFormat: parsed.hourFormat === "12" || parsed.hourFormat === "24"
        ? parsed.hourFormat
        : DEFAULT_DATE_TIME_PREFERENCES.hourFormat
    };
  } catch {
    return { ...DEFAULT_DATE_TIME_PREFERENCES };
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
