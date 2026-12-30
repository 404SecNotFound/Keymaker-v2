// Per document only. Never store a preference or put it in a backup.
export const PRIVACY_PROFILES = {
  Standard: { idleMinutes: 5, clipboardSeconds: 60 },
  Enhanced: { idleMinutes: 2, clipboardSeconds: 30 },
  Maximum: { idleMinutes: 1, clipboardSeconds: 10 },
} as const;

export type PrivacyProfile = keyof typeof PRIVACY_PROFILES;
export const LOCK_WARN_SECONDS = 30;
