import type { DateTimePreferences } from "./format";

export const DEFAULT_PREFERRED_PORT = 24680;
export const DEFAULT_THEME = "system" as const;
export const DEFAULT_DATE_TIME_PREFERENCES: Readonly<DateTimePreferences> = Object.freeze({
  timeZone: "system",
  dateFormat: "system",
  hourFormat: "system"
});
