"use client";

import { useKeySelection } from "./use-key-selection";
import { useMaskOnHide } from "@/hooks/use-mask-on-hide";
import { useUpdateHold, useLeaveWarning } from "@/hooks/use-update-hold";
import { PRIVACY_PROFILES, LOCK_WARN_SECONDS, type PrivacyProfile } from "@/lib/privacy-profile";
import { flushSync } from "react-dom";
import { deadlineAfter, remainingMs, type Deadline } from "@/lib/session-deadline";
import { portable, showBuildDetails } from "@/lib/portable";

/**
 * The Encryptor tool's shared state: every piece of it more than one tab
 * module reads or writes, plus the handlers that touch it. This is the
 * "brain" half of the split described in `encryptor-tool.tsx`'s header — the
 * "view" half is `secret-form.tsx`, `recovery-tab.tsx` and `shares-dialog.tsx`,
 * which all read this hook's return value through `EncryptorContext`.
 *
 * Moved verbatim out of the body of `EncryptorTool()` as part of the module
 * split. It stayed one hook rather than several smaller ones because the
 * state inside it is genuinely cross-referential — `processData` alone reads
 * or writes upward of thirty of the pieces below — and splitting it further
 * would mean threading that many values between hooks for no behavioural
 * gain, which is a worse trade than one large, cohesive file. See CLAUDE.md's
 * note on not chasing a line count at the cost of clarity.
 */
import {
  useState,
  useRef,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useReducer,
  type ChangeEvent,
  type DragEvent,
} from "react";
import type { InspectorPlan } from "@/components/container-inspector";
import type { CommandBarItem } from "@/components/command-bar";
import { emptySeedWords, seedWordsFromText } from "@/components/seed-grid";
import { seedSealBlocked, seedSealState, type SeedChecksum } from "@/lib/seed-seal-gate";
import { armorKeym2, KEYM2_HEADER_PEEK_BYTES, type WriteStage } from "@/lib/keym-v2";
import { accessPolicy, editShares, recoveryRequirements, describeWayIn, enrolsPasskey, shamirRequestOf, type AccessPolicy } from "@/lib/access-policy";
import {
  describeAccessRule,
  initialWorkflow,
  latestExports,
  mergePrintoutCoverage,
  settingsChanges,
  workflowReducer,
  workflowSteps,
  type CreationSettings,
  type PrintoutCoverage,
} from "@/lib/backup-workflow";
import { looksLikeSelfExtract, extractSelfExtract } from "@/lib/keym-v2-selfextract";
import { sha256Hex, verifyChanges, type VerifiedInput } from "@/lib/verify-evidence";
import { paperLayout, looksLikePaperPart, describePaperPart, decodePaperPartsAny, splitPaperParts } from "@/lib/keym-v2-paper";
import { decodeAllQrImage, decodeQrImages, QrDecodeError } from "@/lib/qr-decode";
import { meetsPasswordPolicy } from "@/lib/password-policy";
import { rehearsalFailureMessage } from "./rehearsal-message";
import {
  BookOpen,
  KeyRound,
  Lock,
  Unlock,
  RefreshCw,
  Globe,
  Dices,
  ShieldCheck,
  LifeBuoy,
  Trash2,
  Timer,
  FolderOpen,
  ScrollText,
  FileAudio,
} from "lucide-react";
import { useToast } from "@/hooks/use-toast";
import {
  inspectKeym,
  isArgon2idAvailable,
  isUserFacingError,
  KeymakerError,
  warmCryptoDependencies,
  MAX_PLAINTEXT_SIZE,
  MAX_CONTAINER_SIZE,
  oversizeRecoveryHelp,
  MAX_BASE64_INPUT_CHARS,
  MAX_TEXT_PLAINTEXT_BYTES,
  MAX_TEXT_ARMOR_CHARS,
  KdfId,
  CipherId,
  DEFAULT_ARGON2ID,
  type KdfParams,
  type DetectedFormat,
  detectFormat,
  loadKeym2,
  secureErase,
} from "@/lib/keymaker-crypto";
import {
  encryptViaWorker,
  encryptFileViaWorker,
  calibrateViaWorker,
  decryptViaWorker,
  verifyViaWorker,
  verifyFileViaWorker,
  openFileViaWorker,
  drainOpenedFileViaWorker,
  discardOpenedFile,
  openedFileHeld,
  cancelAllCryptoWork,
  warmCryptoWorker,
  waitForWorkerProven,
  workerKnownUnavailable,
  workerProvenNow,
  onWorkerUnavailable,
} from "@/lib/crypto-client";
import { SAVE_DIALOG_WAIT_MS } from "@/lib/worker-probe-policy";
import {
  canSaveToDisk,
  chooseSaveTarget,
  SaveFailed,
  SAVE_PICKER_FAILED,
  DECRYPT_SAVE_PICKER_FAILED,
  type SaveTarget,
} from "@/lib/save-target";
import {
  describeCalibration,
  type DeviceFit,
} from "@/lib/kdf-calibration";
import { EFF_LARGE_WORDLIST, EFF_LARGE_WORDLIST_SIZE } from "@/lib/eff-wordlist";
import {
  type Mode,
  type InputType,
  type InputChoice,
  type Bip39Module,
  type GeneratedSecret,
  type KdfChoice,
  type Door,
  type VerifyResult,
  type DecryptedQrStatus,
  type RehearsalState,
  type Receipt,
  loadBip39,
  parseShareLines,
  shareInputRejection,
  isShareText,
  mergeScannedShares,
  base64ToUint8Array,
  containerFromTextFile,
  validateAndSanitizeFile,
  triggerDownload,
  KEY_FILE_MISSING_NOTICE,
  GENERATED_KEY_FILE_NAME,
  markGeneratedKeyFile,
  isGeneratedKeyFile,
  exportCanvasPng,
  paintedFrame,
  preparePaperParts,
  kdfLabelOf,
  cipherLabelOf,
  randomFilenameSuffix,
  fileLimits,
  pickerLimit,
  encryptTooLarge,
  decryptOpenTooLarge,
  verifyTooLarge,
  notStreamableRefusal,
  decryptedFileName,
  NOTHING_SAVED_ON_STOP,
  NOTHING_DECRYPTED_SAVED_ON_STOP,
  DECRYPT_SAVE_FAILED,
  OPENED_BACKUP_CLOSED,
  type PendingSave,
  DOORS,
  BASE_PATH,
  KEYMAKER_REPO,
  NOTHING_PASTED,
  KEYM_V1_TEXT_PREFIX,
  KEYM_V2_TEXT_PREFIX,
  PASSWORD_CHARSET,
  PASSWORD_LENGTH,
  PASSWORD_ENTROPY_BITS,
  PASSPHRASE_WORDS,
  PASSPHRASE_SEPARATOR,
  PASSPHRASE_ENTROPY_BITS,
} from "./shared";

/**
 * Everything the Encryptor tool's tabs and dialogs share, in one hook. The
 * return value is provided to the tab modules through `EncryptorContext`;
 * see `context.tsx`.
 */
/** The screens of guided mode, in order. */
export type GuideScreen = "content" | "access" | "review" | "saved-copy" | "recovery";
export const GUIDE_SCREENS: GuideScreen[] = ["content", "access", "review", "saved-copy", "recovery"];
/** Opening a backup has no saving or testing step, so its guide ends at the button. */
export const GUIDE_SCREENS_DECRYPT: GuideScreen[] = ["content", "access", "review"];
/** The one thing the app keeps in browser storage: whether the guide is on. */
export const GUIDE_STORAGE_KEY = "keymaker.guided";

export function useEncryptorState() {
  const [mode, setMode] = useState<Mode>("encrypt");
  /** The last mode that owns a form (anything but Tools), so a return from a
   *  Tools peek can be told apart from a switch to a different form. */
  const formModeRef = useRef<Mode>("encrypt");
  const [workspacePage, setWorkspacePage] = useState<"workbench" | "workspace" | "recovery" | "docs">("workbench");
  const [compactNavigation, setCompactNavigation] = useState(false);
  useEffect(() => {
    const query = window.matchMedia("(max-width: 760px)");
    const sync = () => setCompactNavigation(query.matches);
    sync();
    query.addEventListener("change", sync);
    return () => query.removeEventListener("change", sync);
  }, []);
  const [inputType, setInputType] = useState<InputType>('file');
  /**
   * Seed Phrase mode — the grid editor for the text input.
   *
   * Not a third input type. `textSecret` stays the plaintext the crypto path
   * seals, and the grid is another editor for it: every change to the cells
   * writes the joined words back, so nothing downstream — the size gate, the
   * inspector's byte count, the encrypt call — has a second field to know
   * about. `seedWords` is the same secret in its own shape and is wiped with
   * it; its length is the phrase length, a layout choice that stays.
   */
  const [seedMode, setSeedMode] = useState(false);
  const [compactSeed, setCompactSeed] = useState(false);
  // Either dialog may hold private data before the grid has a single word.
  // Keep only the kind and operation here. Closing unmounts the editor.
  const [seedDialog, setSeedDialog] = useState<{ kind: "qr" | "picker"; token: number } | null>(null);
  const seedImportToken = seedDialog?.kind === "qr" ? seedDialog.token : null;
  const [seedOverflow, setSeedOverflow] = useState<string | null>(null);
  const [seedWords, setSeedWords] = useState<string[]>(() => emptySeedWords(12));
  /**
   * What the textarea held when Seed phrase mode was entered, and what entry
   * wrote in its place, kept only when entering rewrote it (the grid keeps
   * letters a-z, lowercased, 24 words at most). Leaving the mode puts the
   * original back if the secret is still exactly `cleaned`, so a
   * Text -> Seed -> Text round trip, or a mis-click on the pill, never changes
   * what a plain Encrypt seals. A grid edit that leaves the words as they were
   * (a length button pressed and pressed back, a word changed and changed
   * back) does not count as an edit; one that changes them does, and the
   * cells' words are kept. Leaving always clears it, so it cannot overwrite a
   * later secret. It is a secret like the cells and is wiped with them.
   */
  const [preSeedText, setPreSeedText] = useState<{ original: string; cleaned: string } | null>(null);
  /** The lazily loaded wordlist, held as state so the grid re-renders when it lands. */
  const [bip39, setBip39] = useState<Bip39Module | null>(null);
  /**
   * The grid's checksum verdict, kept with the phrase it was computed for so a
   * stale answer is never read for a phrase that has since changed. It lives
   * here rather than in the grid because the Encrypt button waits on it: see
   * `src/lib/seed-seal-gate.ts`.
   */
  const [seedChecksum, setSeedChecksum] = useState<SeedChecksum>(null);
  /**
   * Words confirmed after a Compact import or a checksum mismatch. Reset on
   * every edit or import, including replacement with the very same words.
   */
  const [seedConfirmedPhrase, setSeedConfirmedPhrase] = useState<string | null>(null);
  const [file, setFile] = useState<File | null>(null);
  // True only while a QR image is being decoded, to disable the scan control
  // and show progress. Decoding is a few milliseconds for the app's own
  // exports but can be longer for a large phone photo.
  const [qrScanBusy, setQrScanBusy] = useState(false);
  const scanGeneration = useRef(0);
  const qrInputRef = useRef<HTMLInputElement>(null);
  const shareQrInputRef = useRef<HTMLInputElement>(null);
  const [textSecret, setTextSecret] = useState('');
  const [outputText, setOutputText] = useState('');
  const [password, setPassword] = useState('');
  // Non-null only while `password` is exactly what a generator produced.
  // Gates the entropy figure, which is meaningless for a typed password.
  const [generated, setGenerated] = useState<GeneratedSecret | null>(null);
  const [showPassword, setShowPassword] = useState(false);
  // Prerender the same guided screen a new visitor will use. The only
  // persisted preference is an explicit choice of Guide On or Off.
  const [guided, setGuidedState] = useState(true);
  const [guideScreen, setGuideScreen] = useState<GuideScreen>("content");
  useLayoutEffect(() => {
    let stored: string | null = null;
    try {
      stored = window.localStorage.getItem(GUIDE_STORAGE_KEY);
    } catch {
      // Private windows and blocked site data land here.
    }
    setGuidedState(stored !== "off");
  }, []);
  const setGuided = useCallback((on: boolean) => {
    setGuidedState(on);
    if (on) setGuideScreen("content");
    try {
      window.localStorage.setItem(GUIDE_STORAGE_KEY, on ? "on" : "off");
    } catch {
      // The switch still works for this visit.
    }
  }, []);
  /**
   * Whether a generated password has been shown since it was made. Encrypt
   * is held until it has, and so is Next on the guide's password step, because
   * the field is masked and the password is cleared once the backup is sealed.
   */
  const [generatedSeen, setGeneratedSeen] = useState(false);
  // A newly generated password has been seen only if the field is showing at
  // that moment. Having seen an earlier one does not count for this one.
  const showPasswordRef = useRef(showPassword);
  showPasswordRef.current = showPassword;
  useEffect(() => {
    setGeneratedSeen(generated !== null && showPasswordRef.current);
  }, [generated]);
  useEffect(() => {
    if (generated && showPassword) setGeneratedSeen(true);
  }, [generated, showPassword]);
  const [showTextSecret, setShowTextSecret] = useState(false);
  // Advanced encryption options (Encrypt tab only — the KEYM container is
  // self-describing, so decryption needs no knobs).
  const [isAdvancedOpen, setIsAdvancedOpen] = useState(false);
  /**
   * Section 06, part c. "Format detail": KDF parameters, header bytes and
   * offsets. Off by default and never stored, since the app keeps nothing
   * between visits. Off still names every KDF and cipher, every way in, the
   * version and every warning; see `lib/detail-level.ts`.
   */
  const [formatDetail, setFormatDetail] = useState(false);
  // Argon2id is the default: the user who never opens Advanced should get the
  // memory-hard KDF, not the weaker one. It needs WebAssembly, though, so
  // availability is probed on mount and we fall back visibly rather than
  // presenting a default that cannot run. Until the probe resolves the choice
  // is optimistic — the Encrypt button cannot be reached faster than a
  // microtask, and a failed probe corrects it before any derivation.
  const [kdfChoice, setKdfChoice] = useState<KdfChoice>("argon2id");
  const [argon2Available, setArgon2Available] = useState<boolean | null>(null);
  const [argonTimeCost, setArgonTimeCost] = useState(DEFAULT_ARGON2ID.timeCost);
  const [argonMemoryMiB, setArgonMemoryMiB] = useState(DEFAULT_ARGON2ID.memoryKiB / 1024);
  const [argonParallelism, setArgonParallelism] = useState(DEFAULT_ARGON2ID.parallelism);
  // Roadmap 2.5. `deviceFit` outlives the calibration itself on purpose: once
  // this device has been measured, every slider position can be priced against
  // it, not just the one calibration happened to pick.
  const [deviceFit, setDeviceFit] = useState<DeviceFit | null>(null);
  const [calibrating, setCalibrating] = useState(false);
  const [calibrationNote, setCalibrationNote] = useState<string | null>(null);
  const [suggestedMemory, setSuggestedMemory] = useState<number | null>(null);
  const calibrationRun = useRef(0);
  const cancelCalibration = useCallback(() => {
    calibrationRun.current++;
    setCalibrating(false);
    setSuggestedMemory(null);
    setCalibrationNote(null);
  }, []);
  const finishCalibration = (accept: boolean) => {
    if (suggestedMemory === null) return;
    cancelCalibration();
    if (accept) setArgonMemoryMiB(suggestedMemory);
    setCalibrationNote(`Memory set to ${accept ? suggestedMemory : argonMemoryMiB} MiB.`);
  };

  /**
   * One second, and it is a judgement rather than a measurement.
   *
   * Long enough that brute force costs an attacker real money, short enough
   * that someone unlocking a backup on a phone does not think it has hung. The
   * fixed 64 MiB default was aiming at roughly this on a mid-range laptop;
   * calibration aims at the same target on whatever machine is actually here.
   */
  const CALIBRATION_BUDGET_MS = 1000;

  const runCalibration = useCallback(async () => {
    const run = ++calibrationRun.current;
    setSuggestedMemory(null);
    setCalibrating(true);
    setCalibrationNote(null);
    try {
      const result = await calibrateViaWorker(
        CALIBRATION_BUDGET_MS,
        argonTimeCost,
        argonParallelism
      );
      if (calibrationRun.current !== run) return;
      if (!result) {
        setDeviceFit(null);
        setCalibrationNote(
          "Calibration needs a Web Worker, and this browser did not provide one. Your current settings are unchanged."
        );
        return;
      }
      if (result.limitedBy === "unusable-measurement" || result.params.kdf !== KdfId.ARGON2ID) {
        setDeviceFit(null);
        setCalibrationNote("Measurement was inconsistent. Your settings are unchanged.");
        return;
      }
      setDeviceFit(result.fit);
      const proposed = result.params.params.memoryKiB / 1024;
      if (proposed < argonMemoryMiB) {
        setSuggestedMemory(proposed);
        setCalibrationNote(
          `Memory is still ${argonMemoryMiB} MiB. This measurement suggests ${proposed} MiB. ` +
          "Lower memory makes password guesses less costly. Try measuring again when this device is idle."
        );
        return;
      }
      setArgonMemoryMiB(proposed);
      setCalibrationNote(describeCalibration(result, CALIBRATION_BUDGET_MS));
    } catch {
      if (calibrationRun.current !== run) return;
      setDeviceFit(null);
      setCalibrationNote("Calibration did not finish. Your current settings are unchanged.");
    } finally {
      if (calibrationRun.current === run) setCalibrating(false);
    }
  }, [argonTimeCost, argonParallelism, argonMemoryMiB]);
  const [cipherChoice, setCipherChoice] = useState<CipherId>(CipherId.AES_256_GCM);
  const [obscureFilename, setObscureFilename] = useState(false);
  // Post-decrypt info line: which container format/params were detected.
  const [decryptInfo, setDecryptInfo] = useState<string | null>(null);
  /**
   * v3 §5.2. True when the container opened but its slot table did not
   * authenticate. Separate state rather than a clause on `decryptInfo` because
   * the two say different kinds of thing: that line describes the file, this
   * one reports that part of it has changed since it was written.
   */
  const [slotTableWarning, setSlotTableWarning] = useState(false);
  /**
   * v4 §6: padding is the owner's choice, off until they make it. On, the
   * writer emits a KEYM v4 container whose length states only the bucket
   * the plaintext falls in; off, the usual v3.
   */
  const [hideSize, setHideSize] = useState(false);
  /**
   * The re-seal offer: the format of the backup just opened, when that
   * format is older than today's (v1, v2, IttyBitz), or null. v3 §6 says a
   * v2 backup moves to v3 only by decrypting and re-encrypting, and that it
   * is the owner's decision; this is where the decision is put in front of
   * them, with the backup open.
   */
  const [resealOffer, setResealOffer] = useState<DetectedFormat | null>(null);
  /** What a started re-seal carried to the Encrypt tab: the text, or nothing (a file). */
  const [resealNotice, setResealNotice] = useState<"text" | "file" | null>(null);
  const [showDecryptedText, setShowDecryptedText] = useState(false);
  const [useKeyFile, setUseKeyFile] = useState(false);
  const {keyFile, setKeyFile, keyCheck, confirmKeyFile} = useKeySelection();
  const keyCheckRequired = mode === "encrypt" && useKeyFile && keyCheck !== null && keyCheck !== "matched";
  const [isLoading, setIsLoading] = useState(false);
  // Visual activity only. Completion comes from the actual operation result.
  // Never put file contents or credentials in this state.
  const [fileActivity, setFileActivity] = useState<WriteStage | "assembling" | "verifying" | "decrypting" | null>(null);
  // The last failure of Encrypt/Decrypt/Verify, kept beside the button until
  // the next attempt. A toast alone vanished after a few seconds, leaving no
  // record of why nothing happened. Tagged with its mode because the form is
  // shared and an Encrypt failure must not show on Decrypt.
  const [processError, setProcessError] = useState<{ mode: string; message: string } | null>(null);
  /** Read by the idle-lock interval, which is not re-created on every change. */
  const isLoadingRef = useRef(false);
  useEffect(() => {
    isLoadingRef.current = isLoading;
  }, [isLoading]);
  /**
   * What this browser can do with a large file: save straight to a file the
   * user chooses (`canSaveToDisk`), and run the crypto in a worker. Both are
   * decided after mount, because the page is prerendered and neither is known
   * until it runs in a browser. The worker is assumed until the client gives up
   * on it, so the first paint does not flash a smaller limit on the browsers
   * that have one. A streamed encrypt additionally needs a worker that has
   * answered before it opens the save dialog: when none has (the page has just
   * thrown the last one away, or is still starting it) the press starts the
   * probe and waits up to `SAVE_DIALOG_WAIT_MS` for it, then either goes on to
   * the dialog or says nothing was chosen. A streamed operation still refuses
   * with a typed error if the worker turns out to be missing.
   */
  const [saveToDisk, setSaveToDisk] = useState(false);
  const [workerAvailable, setWorkerAvailable] = useState(true);
  useEffect(() => {
    setSaveToDisk(canSaveToDisk());
    if (workerKnownUnavailable()) {
      setWorkerAvailable(false);
      return;
    }
    // Told, not asked: the state starts optimistic and moves to false only
    // when the client gives up on workers (a worker that died, a constructor
    // that threw, two probes that timed out), whenever that happens. One
    // timed-out or cancelled probe is not that.
    return onWorkerUnavailable(() => setWorkerAvailable(false));
  }, []);
  /** How large a file each action takes in this browser. See `fileLimits`. */
  const limits = useMemo(() => fileLimits({ toDisk: saveToDisk, worker: workerAvailable }), [saveToDisk, workerAvailable]);
  /**
   * A streamed encrypt's progress, 0 to 1, from the chunks written so far; null
   * when no streamed encrypt is running.
   */
  const [saveProgress, setSaveProgress] = useState<number | null>(null);
  /**
   * True while a streamed encrypt is closing its file, which is the moment the
   * backup is saved. Stop and mode or input switches are held off for that
   * moment (see `committingRef`), and the page says it is finishing the save.
   */
  const [saveCommitting, setSaveCommitting] = useState(false);
  /**
   * The same, for callbacks that cannot wait for a render. A switch during
   * the commit would disown an operation whose file is about to exist, and
   * with it any recovery shares that file was written with, which nothing can
   * issue again.
   */
  const committingRef = useRef(false);
  /**
   * The operation number of the streamed encrypt that owns a save target, or
   * null. Stop reads it to say nothing was saved; the operation's own
   * `finally` clears it only if no newer stream has taken it since.
   */
  const streamingSaveRef = useRef<number | null>(null);
  /** What the streamed save in `streamingSaveRef` is writing, so Stop can say which. */
  const streamingKindRef = useRef<"encrypt" | "decrypt">("encrypt");
  /**
   * Phase 1 of a streamed decrypt, done and waiting for phase 2 (see
   * `PendingSave`). The ref is set with the state, by `setPending`, so a
   * callback can read it without waiting for a render.
   */
  const [pendingSave, setPendingSave] = useState<PendingSave | null>(null);
  const pendingSaveRef = useRef<PendingSave | null>(null);
  const setPending = useCallback((next: PendingSave | null) => {
    pendingSaveRef.current = next;
    setPendingSave(next);
  }, []);
  /** A streamed decrypt that was saved: where, and how much. Shown as the result. */
  const [savedDecrypt, setSavedDecrypt] = useState<{ name: string; bytes: number } | null>(null);
  /** Set before the derivation starts when this container will be slow. */
  const [unlockCostNotice, setUnlockCostNotice] = useState<string | null>(null);
  const [isCryptoAvailable, setIsCryptoAvailable] = useState(true);
  const [isQrModalOpen, setIsQrModalOpen] = useState(false);

  /**
   * Verify-only decryption.
   *
   * "Does this backup still open with this password?" is the question people
   * actually have about a container they wrote two years ago, and answering it
   * today means decrypting it and looking at the seed phrase on screen — which
   * is the one thing a careful person does not want to do just to run a check.
   *
   * The AEAD tag *is* the answer: if it verifies, the container is intact and
   * the password is right. So run the identical decryption, then throw the
   * plaintext away without rendering it, writing it to disk, or letting the
   * BIP-39 detector near it.
   *
   * Being precise about what this does not do: authenticating an AEAD ciphertext
   * requires producing the plaintext — neither AES-GCM nor ChaCha20-Poly1305
   * exposes a verify-the-tag-only operation, and WebCrypto has no such API. The
   * plaintext exists in the worker's heap for the length of one call. What is
   * avoided is the part under the user's control: it never reaches the DOM, the
   * clipboard, a Blob, or a file.
   */
  const [verifyOnly, setVerifyOnly] = useState(false);
  const [verifyResult, setVerifyResult] = useState<VerifyResult | null>(null);

  // Recovery kit modal — see the footer.
  const [isRecoveryOpen, setIsRecoveryOpen] = useState(false);

  // Roadmap 4.5. The inheritance plan is a guided orientation on the encrypt
  // path, entered on purpose from the command bar or the link under the doors.
  // It is closed by any mode switch, because it belongs to a deliberate
  // encrypt-and-hand-on session, not to whatever the next tab is doing.
  const [inheritanceOpen, setInheritanceOpen] = useState(false);

  /**
   * The command bar (⌘K / Ctrl+K).
   *
   * Every entry calls a handler that already exists on the page — the bar adds
   * reach, never capability, which is what keeps it out of the security
   * argument entirely. The list itself is built beside the render, where the
   * handlers it names are in scope; see `commandBarCommands`.
   */
  const [isCommandBarOpen, setIsCommandBarOpen] = useState(false);
  /**
   * Which modifier the hint in the header advertises. Resolved after mount:
   * the export is static HTML, so the server render has no platform to ask,
   * and "Ctrl K" is the honest default for the first paint — it is also
   * accepted everywhere, ⌘ being the alias rather than the rule.
   */
  const [isApplePlatform, setIsApplePlatform] = useState(false);

  useEffect(() => {
    setIsApplePlatform(/Mac|iPhone|iPad/.test(navigator.platform));
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        // Both browsers put something on Ctrl+K (search-from-address-bar);
        // while this page has focus the palette wins, which is the trade
        // every ⌘K app makes.
        e.preventDefault();
        // The one-time shares dialog refuses Escape and outside clicks because
        // closing it destroys the only copy. The palette's mode commands reset
        // the form, which drops the shares the same way, so it stays shut
        // while they are on screen.
        if (issuedSharesRef.current !== null) return;
        setIsCommandBarOpen((open) => !open);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  const [privacyProfile, setPrivacyProfile] = useState<PrivacyProfile>("Standard");
  const { idleMinutes, clipboardSeconds } = PRIVACY_PROFILES[privacyProfile];
  const idleMs = idleMinutes * 60_000;
  // Panels keep their own sensitive data. Only their occupancy and the
  // lifetime of a foreground Audio worker belong to the shared idle lock.
  const [diceDraft, setDiceDraft] = useState(false);
  const [audioSession, setAudioSession] = useState<"empty" | "draft" | "working">("empty");
  /**
   * Expiry of the current clipboard copy, or null.
   *
   * A deadline rather than a countdown integer, so the ticking effect owns the
   * display and nothing has to fire a side effect from inside a state updater.
   */
  const [clipboardDeadline, setClipboardDeadline] = useState<(Deadline & { seconds: number }) | null>(null);
  /**
   * True from a copy until the overwrite it armed has run. A ref rather than
   * the deadline state because the wipe reads it from a callback with no
   * dependencies, and what the wipe needs to know is only whether a secret of
   * ours is still out there.
   */
  const clipboardArmedRef = useRef(false);
  const [clipboardSecondsLeft, setClipboardSecondsLeft] = useState<number | null>(null);
  /**
   * The deadline passed but the browser refused the overwrite.
   *
   * Chromium rejects `navigator.clipboard.writeText` with
   * `NotAllowedError: Document is not focused` whenever the tab is not the
   * active one, and "copied the secret, switched to another app to paste it"
   * is the normal state of affairs at the deadline. Dropping the
   * countdown on that rejection left the secret in the clipboard with the UI
   * implying it had gone: the same promise-we-cannot-keep as the old
   * read-and-compare, one layer down. While this is set the clear stays armed
   * and is retried the moment the page is in a position to succeed.
   */
  const [clipboardClearPending, setClipboardClearPending] = useState(false);
  // A background clear can take time to resolve or reject. Keep the update
  // guard through the gap between dropping the deadline and arming a retry.
  const [clipboardWrites, setClipboardWrites] = useState(0);
  // A browser write cannot be cancelled. Keep a later copy from racing
  // either the outstanding write or its compensating clear.
  const clipboardBusyRef = useRef(0);
  const clipboardGeneration = useRef(0);
  // Applying a profile counts as activity. Shorten a pending clear from
  // its original copy time on both clocks, never from the profile change.
  const applyPrivacyProfile = (next: PrivacyProfile) => {
    if (clipboardBusyRef.current > 0) return;
    activityRef.current?.();
    setPrivacyProfile(next);
    const seconds = PRIVACY_PROFILES[next].clipboardSeconds;
    setClipboardDeadline(current => {
      if (!current || current.seconds <= seconds) return current;
      const delta = (current.seconds - seconds) * 1000;
      return { wall: current.wall - delta, monotonic: current.monotonic - delta, seconds };
    });
  };
  const writeClipboard = useCallback(async (value: string) => {
    clipboardBusyRef.current++;
    setClipboardWrites(n => n + 1);
    try {
      await navigator.clipboard.writeText(value);
    } finally {
      clipboardBusyRef.current--;
      setClipboardWrites(n => n - 1);
    }
  }, []);

  // Ignore late responses from earlier clear attempts. A refused clear
  // stays visible until a retry succeeds or a new copy takes its place.
  const clearAttempt = useRef(0);
  const overwriteClipboard = useCallback(async () => {
    const id = ++clearAttempt.current;
    try {
      await writeClipboard("");
      if (id === clearAttempt.current) setClipboardClearPending(false);
    } catch {
      if (id === clearAttempt.current) setClipboardClearPending(true);
    }
  }, [writeClipboard]);

  // Auto-lock. idleDeadlineRef is a ref because it is written on every pointer
  // and key event: as state it would re-render the whole tool on mouse-down.
  const idleDeadlineRef = useRef<Deadline>({ wall: 0, monotonic: 0 });
  const [lockSecondsLeft, setLockSecondsLeft] = useState<number | null>(null);

  /**
   * Monotonic id of the crypto operation that currently owns the UI.
   *
   * A ref, not state: it must be readable synchronously from inside an async
   * closure that started several renders ago, and bumping it must not itself
   * trigger a render.
   */
  const opSeqRef = useRef(0);
  /**
   * True while a press of Encrypt File is waiting for the worker to answer,
   * before the save dialog. A second press in that window is ignored: it
   * would otherwise take over the first one's operation number and run its own
   * wait, and the person would get one dialog from whichever press survived
   * rather than from the one they were waiting on.
   */
  const gateWaitRef = useRef(false);
  /**
   * Counts every committed change to what a press reads (`processData`
   * changes whenever any of it does). A press that waits compares the number
   * it started with: a different one means the form it was acting on is gone.
   */
  const formVersionRef = useRef(0);
  /**
   * The sidebar view as last committed. The Workspace, Recovery and Docs items
   * change it without touching the operation counter, so a press that waited
   * reads it here to learn that the Encrypt view is no longer on screen.
   */
  const workspacePageRef = useRef<"workbench" | "workspace" | "recovery" | "docs">("workbench");

  // Decrypted-result QR modal state. This is purely a display-side concern —
  // the QR is generated from the already-decrypted `outputText`. It does not
  // touch the cryptography or the encrypted file format.
  // The SeedQR payload is intentionally NOT stored in state — it is derived
  // from `words` at render time, and only while the QR is revealed, to keep
  // the encoded secret out of long-lived component state.
  const [isDecryptedQrModalOpen, setIsDecryptedQrModalOpen] = useState(false);
  // Default to blurred whenever the modal opens. Same shoulder-surfing
  // protection as the decrypted-text Textarea — the user must deliberately
  // click to reveal the QR before scanning.
  const [isDecryptedQrRevealed, setIsDecryptedQrRevealed] = useState(false);
  const [decryptedQrStatus, setDecryptedQrStatus] = useState<DecryptedQrStatus>({
    kind: "idle",
  });
  // Encrypt-side seed check for the subtle border tint on the secret text
  // field: 'valid' → green, 'invalid' → red (seed-shaped but failing
  // validation, i.e. a likely typo), 'none' → neutral (ordinary text).
  /**
   * Set when the text field refused an oversized input (U4).
   *
   * A separate piece of state rather than a toast: a toast is gone in a second
   * and the user is left looking at a field that silently did not take their
   * paste. This is a *state* of the field, so it renders next to the field and
   * stays until they act on it.
   */
  const [textInputRejected, setTextInputRejected] = useState<string | null>(null);

  const [textSecretSeedStatus, setTextSecretSeedStatus] = useState<
    "none" | "valid" | "invalid"
  >("none");
  const { toast } = useToast();

  /**
   * The armored output with its line breaks removed, for the QR code only.
   *
   * Armor is wrapped at 64 columns because that is what makes it survivable in
   * a textarea, an email and on paper. A QR code is none of those: capacity is
   * a hard cliff at QR_MAX_BYTES, and the newlines are pure overhead against
   * it. Measured on a container that just fits — 2 942 bytes compact becomes
   * 2 987 wrapped, over the 2 953 limit — so wrapping the QR payload would
   * take codes that scan today and turn them into "use the copy button
   * instead".
   *
   * Whitespace is not part of the encoding, so this scans to the same
   * container.
   */
  const outputTextForQr = outputText.replace(/\s+/g, "");


  // Derived, not stored — cheap (5 regex tests) and always consistent with
  // `password`, removing a state variable and its sync points.
  const passwordMeetsPolicy = meetsPasswordPolicy(password, generated !== null);

  /**
   * §4.6 recovery shares.
   *
   * Enrolment is a *write* option, so it lives with the cipher and KDF rather
   * than as a separate flow: the slot has to be added while a secret that opens
   * the container is in hand, and that moment is the encrypt itself.
   *
   * Defaults are 2-of-3, not 3-of-5. Three pieces of paper is a thing a person
   * will actually place — a lawyer, a sibling, a safe — and a scheme nobody
   * completes protects nothing. The picker goes to 8 either way.
   */
  const [shamirEnabled, setShamirEnabled] = useState(false);
  // §4.7. Encrypt side: enrol a passkey alongside the password. Never instead
  // of it — the container the writer produces always carries the passphrase
  // slot too, which is how the never-travels-alone rule is satisfied here.
  const [passkeyEnabled, setPasskeyEnabled] = useState(false);
  const [passkeySupported, setPasskeySupported] = useState(false);
  // Keep incomplete number edits out of the policy. Only a valid pair can
  // replace the last committed rule, and no operation can use a draft.
  const [shareFields, setShareFields] = useState(() =>
    editShares("2", "3", { threshold: 2, count: 3 })
  );
  const { threshold: shamirThreshold, count: shamirCount } = shareFields.committed;
  const shareDraft = (threshold: string, count: string) =>
    setShareFields((previous) => editShares(threshold, count, previous.committed));
  const shareError = shamirEnabled && mode === "encrypt" ? shareFields.error : null;
  /**
   * §4.8. The strips open the backup only together with the password: one slot
   * that takes both, and nothing beside it. Off by default, because it makes a
   * forgotten password, or too few strips, the end of the backup.
   */
  const [sharesNeedPassword, setSharesNeedPassword] = useState(false);
  const [issuedShares, setIssuedShares] = useState<{
    threshold: number;
    shares: string[];
    /** §4.8: these strips open the backup only together with the password. */
    withPassword?: boolean;
  } | null>(null);
  /**
   * "Put the whole backup on every strip", for a backup small enough to fit
   * one printed symbol. Off by default and reset with every new share set: it
   * changes who can open the backup without the owner, so it is chosen each
   * time, never inherited.
   */
  const [stripsCarryBackup, setStripsCarryBackup] = useState(false);
  /**
   * The rehearsal — test the backup before you trust it.
   *
   * Shares are shown once with a strong warning, then gone, and the first
   * time anyone learns whether they work is the day they are needed. This
   * walks the owner through the heir's path while the strips are still on
   * screen: paste any k of them, exactly as an heir would, and the container
   * is opened with them alone — no password — through the same worker call
   * the verify-only unlock uses, and closed again without a byte reaching
   * the DOM, the clipboard, or a Blob. What is reported is that it opened,
   * how long it took, and which strips did it. The worker's verify keeps the
   * plaintext on its side and erases it there; only its length comes back.
   *
   * The pasted strips are secrets (any k of them are the password) and are
   * wiped with everything else. The outcome is not a secret, and it is not
   * kept either: it goes onto the next paper vault as ink and is discarded
   * with the rest, because the app stores nothing and the sheet in the
   * drawer is where a rehearsal record belongs.
   */
  const [rehearsalOpen, setRehearsalOpen] = useState(false);
  const [rehearsalInput, setRehearsalInput] = useState("");
  /** §4.8: the password, for rehearsing strips that open the backup only with it. */
  const [rehearsalPassword, setRehearsalPassword] = useState("");
  const [rehearsalInputRejected, setRehearsalInputRejected] = useState<string | null>(null);
  const [rehearsal, setRehearsal] = useState<RehearsalState>({ kind: "idle" });
  const rehearsalLines = useMemo(() => parseShareLines(rehearsalInput), [rehearsalInput]);
  /**
   * The workbench pane's copy of the opening bytes of the last container this
   * session wrote — captured before the download hands the only full copy to
   * the browser, because a file encrypt keeps nothing else around to parse.
   * Ciphertext header and slot table only, never key material, but it still
   * describes the user's backup, so it is wiped with everything else.
   */
  const [sealedPeek, setSealedPeek] = useState<Uint8Array | null>(null);
  /**
   * "Check this printout", on the Recovery page: one line per photo, saying
   * whether its code read back and whether it belongs to the backup this
   * session wrote. Null until a check has run. Never holds a decrypted byte:
   * the check derives no key and combines no shares.
   */
  const [printoutFindings, setPrintoutFindings] = useState<
    { file: string; text: string; problem: boolean }[] | null
  >(null);
  /**
   * Section 06. Which container symbols of this backup's printout have been
   * photographed back and matched to it, across every check since it was
   * written. The "Saved copy" step is done only when all of them have.
   */
  const [printoutCoverage, setPrintoutCoverage] = useState<PrintoutCoverage | null>(null);
  const [printoutBusy, setPrintoutBusy] = useState(false);
  const printoutInputRef = useRef<HTMLInputElement>(null);
  /** The live camera scanner, and whether this browser offers a camera at all. */
  const [cameraOpen, setCameraOpen] = useState(false);
  const [cameraAvailable, setCameraAvailable] = useState(false);
  useEffect(() => {
    setCameraAvailable(typeof navigator !== "undefined" && !!navigator.mediaDevices?.getUserMedia);
  }, []);
  /**
   * The receipt — the seal as a ceremony (10× plan, Bet 6).
   *
   * Press Encrypt, spinner, toast, output: correct and forgettable, and the
   * next steps — download, print, issue shares, rehearse — were scattered
   * across the form and the footer. The moment of completion is the one
   * moment the owner is certain to be paying attention, so it gets a receipt
   * instead of a toast: what was written, how it is protected (in the same
   * words the inspector uses, from the same function), the ways in, what left
   * this device (nothing), and the three real next steps as buttons. It is
   * state, not a secret — it names no key material — and it is cleared with
   * the output it describes.
   */
  const [receipt, setReceipt] = useState<Receipt | null>(null);
  /**
   * Section 06. Where the backup on screen is in its life, with the job that
   * wrote it and every export started from it. See `lib/backup-workflow.ts`:
   * it accepts a result only from the job it is waiting on, so a stale job
   * cannot put the page back into a success state.
   */
  const [workflow, dispatchWorkflow] = useReducer(workflowReducer, initialWorkflow);
  const savedAccess = workflow.phase === "created" ? workflow.sealed.waysIn : null;
  const savedRule = recoveryRequirements(savedAccess ?? []);
  /**
   * Section 06e. The backup this page created, held apart from the output
   * box. `outputText` is shared with the Decrypt tab, where it holds decrypted
   * output, so a tab change has to clear it; the backup is ciphertext, and in
   * Text mode this is the page's only copy of it, so testing it from the
   * Recovery tab must not destroy it. A wipe, a lock, an input switch on the
   * Encrypt tab and a new encrypt still clear it.
   *
   * `armored` is empty for a File-mode backup, which was downloaded when it
   * was written and is not kept. `digest` is the SHA-256 of the container's
   * bytes in either mode, so a verify can tell whether it opened this exact
   * backup, including a saved file loaded back from disk.
   */
  const [created, setCreated] = useState<{ armored: string; digest: string; inputType: "file" | "text" } | null>(null);
  const createdRef = useRef(created);
  useEffect(() => {
    createdRef.current = created;
  }, [created]);
  const createdArmor = created?.armored ?? "";
  const backupFitsOnStrip = !!issuedShares && !!receipt?.onScreen &&
    createdArmor.startsWith("keym2:") && paperLayout(receipt.bytes).symbols === 1;
  useEffect(() => {
    setStripsCarryBackup(false);
  }, [issuedShares, createdArmor]);

  // Printout findings describe one backup. A new seal or a wipe replaces or
  // clears it, and lines saying "belongs to this backup" must go with it.
  useEffect(() => {
    setPrintoutFindings(null);
    setPrintoutCoverage(null);
  }, [receipt, sealedPeek]);
  /**
   * The wipe's acknowledgment, in place of a toast. A wipe is a deliberate
   * act, and a toast that fades in a few seconds is not an acknowledgment of
   * one; this stays until the next thing appears on screen.
   */
  const [wipeAck, setWipeAck] = useState(false);
  /** Decrypt-side twin: read live off the loaded input, before any unlock. */
  const decryptSource = mode === "decrypt" ? (inputType === "file" ? file : textSecret) : null;
  // An old peek cannot describe a replacement input. Keep only a token with
  // the header, so the inspector never retains a File or a full armored paste.
  const peekSourceId = useMemo(() => Symbol(), [decryptSource]);
  // A completed restore belongs to this input only. Retain no file or plaintext.
  const [restoredSource, setRestoredSource] = useState<symbol | null>(null);
  useEffect(() => {
    if (guideScreen !== "review") setRestoredSource(null);
  }, [guideScreen]);
  type InputPeek = { bytes: Uint8Array; sourceId: symbol; totalLength: number | null };
  const [observed, setDecryptPeekState] = useState<InputPeek | null>(null);
  const decryptPeek = observed?.sourceId === peekSourceId ? observed : null;
  /**
   * What `decryptPeek` will hold once the writes made so far have rendered.
   *
   * The peek is read again on every keystroke in the Decrypt tab's text box,
   * and for text that is not a container the answer is null every time. A
   * write of null over null is not free: React cannot always tell it changed
   * nothing, so it queues a re-render of the whole form behind the keystroke.
   * Enough of those without a gap and React throws "Maximum update depth
   * exceeded" from inside the keystroke's own handler, which drops the
   * character. A functional updater would not help, it is queued all the same,
   * so the comparison is made here, against the ref, before anything is
   * queued. The value stored is the one most recently written, in the order
   * the writes were made, which is also the order React applies them in.
   */
  const decryptPeekRef = useRef<InputPeek | null>(null);
  const setDecryptPeek = useCallback((next: InputPeek | null) => {
    if (next === null && decryptPeekRef.current === null) return;
    decryptPeekRef.current = next;
    setDecryptPeekState(next);
  }, []);
  /**
   * Read by the auto-lock interval, which closes over state from the render
   * that armed it. The effect depends on `hasSecretsToLock` only, so by the
   * time the interval fires `issuedShares` in its closure may be a tick old —
   * and this decides which of two toasts the user is told, so it has to be
   * current rather than nearly current.
   */
  const issuedSharesRef = useRef<{ threshold: number; shares: string[]; withPassword?: boolean } | null>(null);
  useEffect(() => {
    issuedSharesRef.current = issuedShares;
  }, [issuedShares]);
  /**
   * 4.2. What the paper vault sheet should render on the next print.
   *
   * Held in state rather than computed inside the print handler because the
   * sheet is React-rendered: `window.print()` snapshots whatever is in the DOM
   * at that instant, so the render has to have happened first. The print is
   * fired from an effect once this lands, not from the click.
   */
  const [paperVault, setPaperVault] = useState<{
    container: Uint8Array;
    /** §7.3 KMPART2 parts, encoded before this state is set so the sheet mounts ready. */
    parts: string[];
    /** The container needs too many symbols to be a paper backup. */
    tooLarge: boolean;
    shares?: string[];
    waysIn: CreationSettings["waysIn"];
    /** §4.6 set codes of the container's share slots, for the owner's sheet. */
    setCodes: string[];
    /** The backup's one paper part, printed on every strip as well, when chosen. */
    stripBackupPart?: string | undefined;
    printedOn: string;
    /** A rehearsal that succeeded this session, to be written on the sheet. */
    rehearsal?: { on: string; strips: number[] } | undefined;
  } | null>(null);
  /*
    4.2. Print after the sheet is in the DOM, not from the click handler.

    `window.print()` snapshots the document synchronously, so calling it in the
    same tick as setState prints the previous render — which is an empty sheet.
    The double rAF waits for React to commit and the browser to lay the QR
    symbols out; printing between those two produces a page of blank squares.

    The sheet is cleared afterwards so the container bytes do not sit in state
    for the rest of the session.
  */
  // §4.7. Whether to offer the control at all. Deliberately not a claim that
  // the *authenticator* can do PRF — there is no way to learn that without
  // prompting, and probing by prompting is what a capability check must not do.
  // A key that cannot derive is caught at enrolment, against an action the user
  // just took.
  useEffect(() => {
    if (portable) return;
    let live = true;
    void (async () => {
      const { probePasskeySupport } = await import("@/lib/webauthn-prf");
      const support = await probePasskeySupport();
      if (live) setPasskeySupported(support.available);
    })();
    return () => {
      live = false;
    };
  }, []);

  useEffect(() => {
    if (!paperVault) return;
    let cancelled = false;
    const id = requestAnimationFrame(() =>
      requestAnimationFrame(() => {
        if (cancelled) return;
        window.print();
        setPaperVault(null);
      })
    );
    return () => {
      cancelled = true;
      cancelAnimationFrame(id);
    };
  }, [paperVault]);

  /**
   * Shares entered to unlock a container, one per line.
   *
   * Kept apart from the password field rather than overloading it. An heir has
   * no password at all, and a field labelled "Password" that also silently
   * accepts share text is the kind of cleverness that reads as a bug to the one
   * person who most needs it to be obvious.
   */
  const [useShares, setUseShares] = useState(false);
  /** §4.7. Decrypt side: unlock with an enrolled passkey instead of a password. */
  const [usePasskey, setUsePasskey] = useState(false);
  const [shareInput, setShareInput] = useState("");
  /** Set when a paste was refused, so the field can say why. Mirrors `textInputRejected`. */
  const [shareInputRejected, setShareInputRejected] = useState<string | null>(null);

  /**
   * The parse, once per change instead of twice per render.
   *
   * `parseShareLines(shareInput)` had three callers, two of them in the render
   * path — the submit-enabled predicate and the "n shares entered" hint — so
   * every keystroke re-split and re-trimmed the whole textarea twice over.
   */
  const shareLines = useMemo(() => parseShareLines(shareInput), [shareInput]);

  const handleShareInputChange = useCallback((next: string) => {
    const rejection = shareInputRejection(next);
    if (rejection) {
      // The text is not kept, unlike the wrong-box paste in the container
      // field. There the rejected content is what the user wants to act on;
      // here it is by definition not a share set, and holding several KB of
      // it in state is the thing being fixed.
      setShareInputRejected(rejection);
      return;
    }
    setShareInputRejected(null);
    setShareInput(next);
  }, []);

  // U25. The toggle can be on while the field is empty — the password is
  // cleared after every operation and the toggle is not — so "revealing" is
  // the conjunction, not the toggle alone. Nothing is being revealed when
  // there is nothing there.
  const revealingPassword = showPassword && password.length > 0;

  // Probe Argon2id support once, and demote the default if WebAssembly is
  // unavailable — a locked-down CSP, an exotic browser, or an embedded
  // webview. Silently leaving Argon2id selected in that case reproduces
  // exactly the failure this probe exists to prevent: a button that appears
  // to work and does nothing.
  useEffect(() => {
    let cancelled = false;
    isArgon2idAvailable().then((available) => {
      if (cancelled) return;
      setArgon2Available(available);
      if (!available) setKdfChoice("pbkdf2");
    });
    // Fetch every lazily-imported crypto dependency now, while the network is
    // presumably still there, so the service worker caches them. Without this
    // a user who loads the page, goes offline, and then picks a cipher they
    // have not used before would find the chunk missing — which would make the
    // README's "works air-gapped after first load" false in exactly the case
    // it matters.
    warmCryptoDependencies();
    // Spawn the crypto worker now too, for the same reason: its chunk should be
    // fetched and cached while the network is available, not at the moment
    // someone presses Encrypt.
    warmCryptoWorker();
    return () => {
      cancelled = true;
      // Leaving a worker running past unmount would keep burning CPU on a
      // derivation whose result nobody can receive.
      cancelAllCryptoWork();
    };
  }, []);

  /**
   * Drive the clipboard countdown, and overwrite when it reaches zero.
   *
   * Derived from the earlier of the two deadlines instead of counting
   * ticks down: a background tab has its timers throttled to roughly once a
   * minute, so a tick-counter would still be showing "43 seconds" long after
   * the minute was up. The clipboard is exactly the thing that must not
   * silently outlive its stated lifetime.
   */
  useEffect(() => {
    if (clipboardDeadline === null) {
      setClipboardSecondsLeft(null);
      return;
    }
    let cancelled = false;
    const tick = () => {
      if (cancelled || !clipboardArmedRef.current) return;
      const left = Math.ceil(remainingMs(clipboardDeadline) / 1000);
      if (left <= 0) {
        clipboardArmedRef.current = false;
        setClipboardDeadline(null);
        setClipboardSecondsLeft(null);
        // Unconditional. Reading first can need permission or focus,
        // and would silently leave the secret behind when refused.
        //
        // A refusal is not the end of it. The write needs document focus,
        // and a background tab does not have it, so the clear is kept armed
        // and retried on return rather than silently abandoned.
        void overwriteClipboard();
        return;
      }
      setClipboardSecondsLeft(left);
    };
    const onReturn = () => {
      if (document.visibilityState === "visible") tick();
    };
    tick();
    const id = setInterval(tick, 1000);
    document.addEventListener("visibilitychange", onReturn);
    window.addEventListener("focus", onReturn);
    window.addEventListener("pageshow", onReturn);
    return () => {
      cancelled = true;
      clearInterval(id);
      document.removeEventListener("visibilitychange", onReturn);
      window.removeEventListener("focus", onReturn);
      window.removeEventListener("pageshow", onReturn);
    };
  }, [clipboardDeadline, overwriteClipboard]);

  /**
   * Retry a refused clipboard clear as soon as the page can plausibly succeed.
   *
   * `focus` and `visibilitychange` are the events that mark a return to the
   * tab; `pointerdown` and `keydown` are belt and braces for a browser that
   * delivers neither (or delivers them before it considers the document
   * focused). A retry that is refused again costs nothing and keeps the
   * notice up; only a write that resolves stands the clear down.
   */
  useEffect(() => {
    if (!clipboardClearPending) return;
    const retry = () => {
      if (!clipboardBusyRef.current) void overwriteClipboard();
    };
    window.addEventListener("focus", retry);
    document.addEventListener("visibilitychange", retry);
    window.addEventListener("pointerdown", retry);
    window.addEventListener("keydown", retry);
    return () => {
      window.removeEventListener("focus", retry);
      document.removeEventListener("visibilitychange", retry);
      window.removeEventListener("pointerdown", retry);
      window.removeEventListener("keydown", retry);
    };
  }, [clipboardClearPending, overwriteClipboard]);

  useEffect(() => {
    if (!window.crypto || !window.crypto.subtle || !window.crypto.getRandomValues) {
      setIsCryptoAvailable(false);
      toast({
        title: "Security Warning",
        description: "Web Crypto API is not available in this browser. This application cannot run securely.",
        variant: "destructive",
        duration: Infinity, // Keep it visible
      });
    }
  }, [toast]);

  // Warm the lazy BIP-39 chunk right after mount: it stays out of the
  // initial bundle, but fetching it now means the service worker caches it
  // while the user is still online, so offline seed detection keeps working.
  useEffect(() => {
    loadBip39()
      .then((m) => setBip39(m))
      .catch(() => {
        // Ignored — processData retries the import and degrades gracefully.
      });
  }, []);

  // Debounced BIP-39 check on the encrypt-side secret text, so a typo'd
  // seed phrase is caught BEFORE it gets encrypted into a long-term backup.
  // Deliberately color-only (border tint) — no text badge that would tell a
  // shoulder-surfer the blurred field holds a seed phrase.
  //
  // The reset to "none" is its own effect, keyed on whether the check applies
  // at all, and not a branch of the one that depends on `textSecret`. In seed
  // mode that effect ran after every keystroke and wrote "none" over "none";
  // React cannot always tell that changed nothing, so each keystroke queued a
  // re-render of the whole form behind its own. Enough of those without a gap
  // between them and React throws "Maximum update depth exceeded" from inside
  // a keystroke, which drops the letter. See tests/browser/seed-burst.spec.ts.
  // The grid reports per word and never needs this whole-phrase verdict.
  const seedCheckIdle =
    mode !== "encrypt" || inputType !== "text" || seedMode || !textSecret.trim();
  useEffect(() => {
    if (seedCheckIdle) setTextSecretSeedStatus("none");
  }, [seedCheckIdle]);
  useEffect(() => {
    if (seedCheckIdle) return;
    let cancelled = false;
    const timer = setTimeout(async () => {
      try {
        const { validateBip39 } = await loadBip39();
        const result = await validateBip39(textSecret);
        if (cancelled) return;
        setTextSecretSeedStatus(
          result.valid ? "valid" : result.seedShaped ? "invalid" : "none"
        );
      } catch {
        if (!cancelled) setTextSecretSeedStatus("none");
      }
    }, 300);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [textSecret, seedCheckIdle]);

  /**
   * The grid's one write path. The cells are the source of truth while the
   * grid is showing; `textSecret` follows them so the encrypt path never has
   * to know which editor was used.
   */
  const handleSeedWordsChange = useCallback((words: string[]) => {
    setSeedOverflow(null);
    setSeedWords(words);
    // The comparison requirement follows a Compact draft through edits.
    if (!words.some(Boolean)) setCompactSeed(false);
    // A confirmation is for the words it was given on. Any edit, even one
    // that puts the same words back, asks for it again.
    setSeedConfirmedPhrase(null);
    setTextSecret(words.filter(Boolean).join(" "));
    setTextInputRejected(null);
  }, []);

  /**
   * Gate the text field before its contents reach React state or the DOM.
   *
   * This runs on every input event, independently of the submit path — which is
   * the whole point of U4. The old size check lived only in `processData`, so a
   * paste was already in state, already laid out by the browser, and had
   * already blocked the main thread for seconds before anything looked at its
   * length. A check that runs after the damage is not a check.
   *
   * Refuses rather than truncates. Silently keeping the first 32 KiB of
   * someone's secret and encrypting *that* is the worst available outcome: it
   * succeeds, produces a container, and loses data without saying so.
   *
   * Byte length, not string length, on the encrypt side — the crypto core's cap
   * is on UTF-8 bytes, and a field measured in UTF-16 code units would disagree
   * with it for any non-ASCII secret.
   */
  const handleTextSecretChange = useCallback(async (
    next: string | { kind: "seedqr"; words: string[]; token: number; compact: boolean },
    fromScan?: number,
  ): Promise<boolean> => {
    // Only explicit, validated imports enter this branch. Never guess from
    // digits typed into a text box or a scan made on the Decrypt tab.
    if (typeof next !== "string") {
      if (mode !== "encrypt" || !seedMode || next.token !== opSeqRef.current || next.token !== seedImportToken) return false;
      setPreSeedText(null);
      setShowTextSecret(false);
      // The grid keys its verdict and effect by the joined phrase. Keep
      // that verdict for identical words. Different words recheck normally.
      handleSeedWordsChange(next.words);
      setCompactSeed(next.compact);
      return true;
    }
    // Manual edits supersede pending image reads and paper checksums.
    // A scan that supplied this text retains ownership through reassembly.
    const read = fromScan ?? ++scanGeneration.current;
    if (fromScan === undefined) setQrScanBusy(false);
    const decrypting = mode === 'decrypt';
    if (decrypting) {
      if (next.length > MAX_TEXT_ARMOR_CHARS) {
        setTextInputRejected(
          `That is ${Math.round(next.length / 1024).toLocaleString()} KB of text. ` +
          `Encrypted text is accepted up to ${MAX_TEXT_ARMOR_CHARS / 1024} KB — ` +
          `for anything larger, decrypt the .keym file itself in File mode. ` +
          NOTHING_PASTED
        );
        return false;
      }
    } else {
      const bytes = new Blob([next]).size;
      if (bytes > MAX_TEXT_PLAINTEXT_BYTES) {
        setTextInputRejected(
          `That is ${Math.round(bytes / 1024).toLocaleString()} KB. ` +
          `Text mode is for secrets up to ${MAX_TEXT_PLAINTEXT_BYTES / 1024} KB — ` +
          `switch to File mode to encrypt something this size. ` +
          NOTHING_PASTED
        );
        return false;
      }
    }
    // §7 as amended by §4.6 — the wrong-box paste, with a real second encoding
    // to be wrong about for the first time.
    //
    // A share is not a container. Without this it reaches the parser, fails on
    // the magic, and reports a generic decryption failure: the exact baffling
    // outcome §7 exists to remove, aimed at the person least equipped to work
    // it out — someone recovering an inheritance from paper.
    //
    // The text is kept, not refused. Throwing away what they just pasted would
    // be the second unhelpful thing to do; the notice says where it belongs.
    if (decrypting && isShareText(next)) {
      setTextInputRejected(
        'That is a recovery share, not an encrypted container. Put the container here, ' +
        'then choose "Use recovery shares" beside the password field to enter it.'
      );
      setTextSecret(next);
      return false;
    }

    // §7.2. A self-extracting page pasted here is the wrong-box paste that
    // section calls the likeliest of all, because the artefact looks least like
    // a backup: it is a web page, and someone who opens it and sees a password
    // box has no reason to think the bytes they need are in the same file.
    //
    // The rule is different from the share above, and deliberately so. §7.2 says
    // a reader that recognises the sentinels MUST *extract and proceed* rather
    // than report — a share in this box cannot be used here, but a page can, so
    // refusing it would be pedantry aimed at someone recovering an inheritance.
    if (decrypting && looksLikeSelfExtract(next)) {
      try {
        const recovered = armorKeym2(extractSelfExtract(next));
        setTextInputRejected(null);
        setTextSecret(recovered);
        toast({
          title: "Backup found inside that page",
          description:
            "That was a self-extracting Keymaker page. The container has been taken " +
            "out of it — type the password to open it.",
        });
        return true;
      } catch (e) {
        // Structural, never routed through the AEAD: a page problem reported as
        // a decryption failure sends someone to retype a password that was
        // never wrong.
        setTextInputRejected((e as Error).message);
        setTextSecret(next);
      }
      return false;
    }

    // §7.1/§7.3. Paper parts, and the same rule §7.2 sets for a self-extracting
    // page: a reader that recognises the encoding and *can* use it must use it.
    //
    // This branch used to only report. It told the reader "scan them all into
    // this box, one per line" — and then, when they did, told them the same
    // thing again, because nothing here ever reassembled anything.
    // `decodePaperParts` was written, exported and reachable from no caller in
    // the app; only `keym2.py join` ever used it. So the one instruction the
    // paper vault gives its own user could not be followed in the tool that
    // gave it.
    //
    // Version-aware: `decodePaperPartsAny` dispatches on the prefix, so a
    // KMPART2 set (what the vault now writes) and any older KMPART1 page both
    // reassemble here. It is async because §7.3's checksums are SHA-256.
    if (decrypting && looksLikePaperPart(next)) {
      const lines = splitPaperParts(next);
      const operation = opSeqRef.current;
      const current = () => read === scanGeneration.current && operation === opSeqRef.current;
      setQrScanBusy(true);
      try {
        // Structural, never routed through the AEAD, for the reason the
        // self-extract branch gives above: a missing page reported as a
        // decryption failure sends someone to retype a password that was
        // never wrong.
        const container = await decodePaperPartsAny(lines);
        if (!current()) return false;
        setTextInputRejected(null);
        setTextSecret(armorKeym2(container));
        toast({
          title: `Paper backup reassembled from ${lines.length} ${lines.length === 1 ? "part" : "parts"}`,
          description: "Type the password to open it.",
        });
        return true;
      } catch (e) {
        if (!current()) return false;
        // Every one of these names what is actually wrong — which part is
        // missing, which was scanned twice, which does not belong to this set.
        // The one-part case is the common one and gets the fuller sentence.
        const part =
          lines.length === 1 ? describePaperPart(lines[0] ?? "") : null;
        setTextInputRejected(
          part
            ? `That is part ${part.index} of ${part.total} of a paper backup. Every one ` +
              `of the ${part.total} parts is needed — scan them all into this box, one per line.`
            : (e as Error).message
        );
        setTextSecret(next);
      } finally {
        if (fromScan === undefined && read === scanGeneration.current) setQrScanBusy(false);
      }
      return false;
    }

    if (!decrypting && compactSeed && next === "") {
      handleSeedWordsChange(emptySeedWords(12));
      return true;
    }
    setTextInputRejected(null);
    setTextSecret(next);
    return true;
  }, [mode, seedMode, compactSeed, seedImportToken, handleSeedWordsChange, toast]);

  const handlePasswordChange = useCallback((pwd: string) => {
    setPassword(pwd);
    // Any edit invalidates the entropy claim — it only holds for the exact
    // string the CSPRNG produced. The generators re-set the descriptor after
    // calling this.
    setGenerated(null);
  }, []);

  /**
   * Drop every piece of state that is a secret, or stands in for one.
   *
   * One function, because there were two and they disagreed. `resetState` and
   * the old `wipeSensitiveState` cleared overlapping-but-different sets, and each new
   * kind of secret had to be remembered in both — which is exactly how the
   * recovery-share state came to survive a reset while being cleared by a
   * wipe, and how a selected key file survived both.
   *
   * The rule for this list: if holding it would let someone open a container,
   * or reveal what is in one, it belongs here. That includes the input-mode
   * toggles — leaving `useShares` on after clearing the shares is harmless,
   * but leaving it on *without* clearing them is the bug this replaces, and a
   * single list is the only way to stop that distinction mattering.
   *
   * Settings the user chose — cipher, KDF, Argon2id cost — are deliberately
   * absent. A wipe is not a reset: someone who has just had the tool lock
   * itself wants their configuration still there when they come back.
   */
  /**
   * Stop the running derivation, keeping everything the user typed.
   *
   * `clearSensitiveState` already terminates the worker, but it also wipes the
   * password, the key file and the chosen container — correct for an auto-lock
   * and wrong for "this is taking too long". Someone who stops a slow unlock
   * wants to not-wait, not to start over.
   *
   * Until now the only way to halt a derivation was to switch input type,
   * which terminates the worker as a side effect of disowning the operation.
   * That works and nobody would ever find it. A container can ask for minutes
   * of work — measured at 315 s for eight PBKDF2 slots at the §6 ceiling — so
   * the way out has to be a button.
   */
  const cancelOperation = useCallback(() => {
    // A streamed encrypt that is closing its file has, in effect, finished:
    // the backup exists once the close resolves, and disowning it now would
    // drop the recovery shares it was written with. The button is not shown
    // during the commit; this covers anything else that reaches here.
    if (committingRef.current) return;
    const streaming = streamingSaveRef.current !== null;
    // Same two steps clearSensitiveState uses: move the counter so the
    // in-flight completion path goes quiet, then actually kill the worker.
    opSeqRef.current++;
    const stopped = cancelAllCryptoWork();
    setIsLoading(false);
    setUnlockCostNotice(null);
    // Same as an input switch: a rehearsal stopped here has no completion path left.
    setRehearsal((r) => (r.kind === "running" ? { kind: "idle" } : r));
    // `stopped` is false when there was no worker to terminate — a browser
    // where the script could not load, running the derivation in this realm.
    // Moving opSeqRef still guarantees the result is discarded, but WebCrypto
    // will finish the work regardless, and saying "cancelled" there would be
    // claiming something the app did not do. Distinguishing the two costs one
    // sentence and keeps the button honest on the browsers least able to
    // afford the wait.
    // A streamed encrypt always has a worker (it refuses without one), so
    // `stopped` is true here. Its file is discarded by the operation's own
    // `finally`, which still runs although the operation is now stale.
    // A streamed decrypt's save is the same: its `finally` discards the file,
    // and the worker's session went with the worker.
    if (streaming) {
      toast({
        title: "Stopped",
        description: streamingKindRef.current === "decrypt" ? NOTHING_DECRYPTED_SAVED_ON_STOP : NOTHING_SAVED_ON_STOP,
      });
      return;
    }
    toast({
      title: stopped ? "Stopped" : "Stopped waiting",
      description: stopped
        // Named for what was stopped: this said "the unlock" during an
        // encryption, and "file" while the input was text.
        ? `The ${mode === 'encrypt' ? 'encryption' : 'unlock'} was cancelled. Your password and ${inputType === 'file' ? 'file are' : 'text are'} still here.`
        : "This browser could not start the background worker, so the derivation " +
          "already under way will run to completion — its result is discarded. " +
          `Your password and ${inputType === 'file' ? 'file are' : 'text are'} still here.`,
    });
  }, [toast, mode, inputType]);

  /**
   * Counts every clear. Panels that hold their own secret-adjacent state and
   * are force-mounted (the dice validator's roll log) cannot be reached by the
   * setters above, so they watch this number instead: a change means "the app
   * just wiped; wipe yours too". A counter rather than a callback registry so
   * a panel that is not mounted has nothing to unregister.
   */
  const [wipeGeneration, setWipeGeneration] = useState(0);

  const clearSensitiveState = useCallback((opts?: {
    sparingIssuedShares?: boolean;
    keepingBackup?: boolean;
    keepingContainer?: boolean;
    finishingSave?: boolean;
  }) => {
    setWipeGeneration((g) => g + 1);
    // Invalidate even work that cannot be interrupted (in-thread WebCrypto).
    // During file close the worker has already finished. Keep only that
    // completion path alive so its receipt and one-time shares can arrive.
    if (!opts?.finishingSave) {
      opSeqRef.current++;
      setIsLoading(false);
    }
    cancelAllCryptoWork();

    // The clipboard is the one holder of a secret outside the page. A copy
    // arms a timed overwrite. A wipe before the deadline used to clear
    // every holder on the page and leave the clipboard as it was, while the
    // toast said the secrets were cleared. Overwritten now, with the same
    // retry-on-return the countdown uses when the browser refuses the write.
    clipboardGeneration.current++;
    if (clipboardArmedRef.current) {
      clipboardArmedRef.current = false;
      setClipboardDeadline(null);
      void overwriteClipboard();
    }
    scanGeneration.current++;
    setQrScanBusy(false);
    // An open scanner holds every strip it has read so far.
    setCameraOpen(false);
    setSeedDialog(null);

    cancelCalibration();
    // Credentials and key material.
    setPassword('');
    setGenerated(null);
    setShowPassword(false);
    setKeyFile(null);
    setUseKeyFile(false);

    // Inputs and outputs. `file` is here because a chosen file is the
    // plaintext: the auto-lock treated a loaded document as nothing at all.
    setFile(null);
    setTextSecret('');
    // The grid's cells are the same secret in another shape. The count is a
    // layout choice and stays.
    setSeedOverflow(null);
    setCompactSeed(false);
    setSeedWords((w) => w.map(() => ""));
    setSeedChecksum(null);
    setSeedConfirmedPhrase(null);
    setPreSeedText(null);
    setTextInputRejected(null);
    setShowTextSecret(false);
    setTextSecretSeedStatus("none");
    // Spared with the shares, and for the same reason. Issued shares exist
    // only on the encrypt side, where `outputText` is the sealed container,
    // ciphertext rather than a secret, and in Text mode the only copy of it.
    // The lock used to keep the shares and wipe this, so the dialog went on
    // showing strips that now opened nothing, its Print paper vault button
    // went dark, and the note under it blamed "a file container".
    //
    // `keepingContainer` keeps it for the same reason without shares: the
    // lock leaves an unsaved Text-mode backup on screen. Only the exact
    // container this page created is kept. On the Decrypt tab the box holds
    // decrypted output, which never matches it and is cleared.
    if (!(opts?.sparingIssuedShares && issuedSharesRef.current !== null)) {
      setOutputText((t) => (opts?.keepingContainer && t !== "" && t === createdRef.current?.armored ? t : ""));
    }
    setShowDecryptedText(false);
    setDecryptInfo(null);
    setSlotTableWarning(false);
    setResealOffer(null);
    setResealNotice(null);
    setVerifyResult(null);
    setProcessError(null);
    // A streamed decrypt waiting to be saved. The worker holds its keys and
    // chunk 0, and `cancelAllCryptoWork` above has just terminated it, which
    // is what ends the session; this takes the page's half.
    setPending(null);
    setSavedDecrypt(null);
    // Section 06e. A tab change keeps the created backup and what is known
    // about it: none of it is a secret, and testing it on the Decrypt tab is
    // the point of the Recovery tab. A wipe or a lock takes it, except that a
    // lock sparing issued shares keeps the container they open, as it always
    // kept the output box for them.
    if (!opts?.keepingBackup) {
      setSealedPeek(null);
      setReceipt(null);
      dispatchWorkflow({ type: "cleared" });
      if (!(opts?.sparingIssuedShares && issuedSharesRef.current !== null)) setCreated(null);
    }

    // Anything rendering a secret.
    setIsQrModalOpen(false);
    setIsDecryptedQrModalOpen(false);
    setIsDecryptedQrRevealed(false);
    setDecryptedQrStatus({ kind: "idle" });

    // §4.6 and §4.7. Each of these is password-equivalent: k shares open the
    // container with no password at all, and the paper vault holds the
    // container and the shares laid out together for printing.
    setUsePasskey(false);
    setUseShares(false);
    setShareInput('');
    setShareInputRejected(null);
    setPaperVault(null);
    // The rehearsal's pasted strips are k shares in a textarea — the
    // password, in effect. Its outcome is discarded with them: the record
    // is the ink on the printed sheet, never state.
    setRehearsalOpen(false);
    setRehearsalInput("");
    setRehearsalPassword("");
    setRehearsalInputRejected(null);
    // A passed rehearsal is evidence about the backup, not a secret, so it
    // stays with the backup across a tab change.
    setRehearsal((r) => (opts?.keepingBackup && r.kind === "ok" ? r : { kind: "idle" }));

    // `issuedShares` is the one thing here that cannot be got back.
    //
    // Everything else on this list is recoverable: a password can be retyped, a
    // file reselected, a container re-downloaded, pasted shares pasted again.
    // Freshly issued shares exist exactly once — the dialog says so, and the
    // share secret was dropped inside the worker the moment they were made.
    // Destroying them does not lock an attacker out of anything either: the
    // container still has the passphrase slot they were enrolled beside, so the
    // only thing lost is the inheritance path the user just set up.
    //
    // So an *explicit* act may destroy them — Wipe now, a reset, a mode change —
    // and a *timer* may not. The dialog exists to be read slowly onto paper, and
    // `idleDeadlineRef` moves on pointerdown, keydown, wheel and touchstart:
    // transcription produces none of those. Wiping on idle is
    // therefore aimed precisely at the user who is doing the right thing.
    if (!opts?.sparingIssuedShares) setIssuedShares(null);
  }, [setPending, cancelCalibration, overwriteClipboard]);

  /**
   * Clear the secrets *and* return the form to its defaults.
   *
   * The only thing this adds is the input-type reset, which is a layout
   * choice rather than a secret — so it is the one line that does not belong
   * in `clearSensitiveState`.
   */
  const resetState = useCallback((keepingBackup = true) => {
    clearSensitiveState({ keepingBackup });
    setInputType('file');
    setSeedMode(false);
    setWipeAck(false);
    // 4.5. A tab click ends the inheritance session the plan was guiding, the
    // same way it resets the form beneath it.
    setInheritanceOpen(false);
  }, [clearSensitiveState]);

  /**
   * The panic wipe, as one named action. It had one caller (the "Wipe now"
   * link under the form); the command bar is the second, and the toast copy
   * must not fork between them — two surfaces describing the same wipe
   * differently is how someone comes to believe there are two wipes.
   */
  const wipeNow = useCallback(() => {
    clearSensitiveState();
    // Acknowledged where the wipe happened, and for as long as the screen
    // stays empty — not in a toast that is gone before it is read.
    setWipeAck(true);
  }, [clearSensitiveState]);

  /**
   * Is there anything on screen worth locking?
   *
   * Arming the timer unconditionally would mean a blank page quietly running a
   * countdown and firing a "wiped" toast at someone who has typed
   * nothing. The timer exists for the state that matters — a password, a
   * plaintext secret, a decrypted result — so it only runs when that exists.
   */
  const hasSecretsToLock =
    // The operation can still own its inputs after the visible fields change.
    isLoading || diceDraft || audioSession !== "empty" || qrScanBusy ||
    // The scanner can hold partial recovery strips before the form has any input.
    cameraOpen ||
    seedDialog !== null ||
    password.length > 0 ||
    textSecret.length > 0 ||
    // Mirrored into `textSecret` on every change, so this clause is never the
    // one that fires — it is here so the list stays the same list as the one
    // in `clearSensitiveState`, by construction rather than by remembering.
    seedWords.some(Boolean) ||
    // The pre-cleaning text can be the only holder: a secret of digits and
    // punctuation cleans to no words at all.
    preSeedText !== null ||
    // The container this page created is ciphertext, and the lock keeps it.
    // Counting it here re-armed the timer forever after a lock, with nothing
    // left to clear. Anything else in the box, decrypted output included, is
    // still a secret.
    (outputText.length > 0 && outputText !== createdArmor) ||
    // KM-R03. Share-only decryption is the case this predicate missed: an heir
    // has no password and may have decrypted a *file*, so all three of the
    // above can be empty while the textarea holds enough shares to open the
    // container. The timer was not armed and the Wipe now button was not
    // rendered — on the one flow where the person at the keyboard is least
    // likely to be at their own desk.
    shareInput.length > 0 ||
    rehearsalInput.length > 0 ||
    issuedShares !== null ||
    paperVault !== null ||
    // A chosen file *is* the secret, and this predicate did not think so. Load
    // a passport scan into Encrypt, walk away, and no timer was armed and no
    // Wipe now button was rendered — the two things that exist for exactly
    // that moment. `keyFile` is the same argument with less ambiguity: it is
    // half the key material, sitting in a file input.
    //
    // Kept in step with `clearSensitiveState` by construction: this predicate
    // asks "is any of it set", that function sets all of it to empty, and both
    // lists are the same list. Adding a secret to one without the other is the
    // bug class that produced every entry above.
    file !== null ||
    keyFile !== null ||
    // A streamed decrypt waiting to be saved: the worker holds the backup's
    // keys and its first chunk of contents for it.
    pendingSave !== null;

  /**
   * Is there anything a wipe would clear? Everything the lock would, plus the
   * backup's container, which a wipe takes and the lock keeps. "Wipe now" and
   * its command stay available while the container is on screen.
   */
  const hasSecretsOnScreen = hasSecretsToLock || outputText.length > 0;

  // A short absence keeps the draft. Previously revealed values need a
  // fresh action to reveal again, even if the idle timer was not armed.
  useMaskOnHide(() => {
    setShowPassword(false);
    setShowTextSecret(false);
    setShowDecryptedText(false);
    setIsDecryptedQrRevealed(false);
    setSeedDialog(dialog => dialog?.kind === "picker" ? null : dialog);
  });

  // Assistive technology can activate the button without pointerdown
  // or keydown. Check expiry on that path too.
  const activityRef = useRef<(() => void) | null>(null);
  const keepOpen = useCallback(() => {
    activityRef.current?.();
    setLockSecondsLeft(null);
  }, []);

  /**
   * Auto-lock on inactivity.
   *
   * Activity is tracked in a ref and sampled once a second, rather than each
   * event resetting a timer in state: pointer and key events fire constantly,
   * and re-rendering the whole tool on every one of them to service a
   * clock would be a poor trade.
   *
   * Only the final LOCK_WARN_SECONDS are rendered. Before that the countdown
   * exists but says nothing, so the common case — someone actively using the
   * tool — sees no chrome at all.
   */
  const audioWorking = audioSession === "working";
  useLayoutEffect(() => {
    if (!hasSecretsToLock) {
      setLockSecondsLeft(null);
      return;
    }

    setLockSecondsLeft(null);
    idleDeadlineRef.current = deadlineAfter(idleMs);
    const working = () => isLoadingRef.current || audioWorking;
    const lockNow = (navigation = false) => {
        // Re-arm before wiping. When issued shares are spared the secrets stay
        // on screen, this effect does not re-run, and the interval keeps
        // sampling, so without this line every following tick was another
        // lock: a fresh toast, another cancelAllCryptoWork, another re-render,
        // once a second, aimed at the person copying one-time shares onto
        // paper. Moving the activity mark here makes the lock fire once per
        // idle period and re-arm naturally if a password is typed later while
        // the shares remain. Clearing the interval instead would leave that
        // later password unprotected, because nothing would restart the clock.
        idleDeadlineRef.current = deadlineAfter(idleMs);
        setLockSecondsLeft(null);
        const sparedShares = issuedSharesRef.current !== null;
        // Section 06f. When the shares stay, so does what the page knows about
        // the backup they open: the receipt, its header, the steps' evidence
        // and a passed rehearsal. None of it is a secret, and clearing it left
        // the dialog showing strips for a backup the rest of the page no longer
        // described. The secrets go either way.
        //
        // A Text-mode backup is kept the same way without shares. Its
        // container exists only on this page until it is saved, it is
        // ciphertext, and clearing it on a timer destroyed a backup the owner
        // had not yet copied. A File-mode backup was downloaded when it was
        // made, so the lock still clears what the page knows about it.
        const keptText = !!createdRef.current?.armored;
        const finishingSave = committingRef.current && streamingKindRef.current === "encrypt";
        clearSensitiveState({
          sparingIssuedShares: true,
          keepingBackup: sparedShares || keptText || finishingSave,
          keepingContainer: keptText,
          finishingSave,
        });
        dispatchWorkflow({type:"plan-locked"});
        const cleared = navigation
          ? "Leaving the page cleared the password, inputs and decrypted output."
          : `Nothing was touched for ${idleMinutes} minute${idleMinutes === 1 ? "" : "s"}, so drafts, passwords and decrypted output were cleared from the page.`;
        toast({
          title: sparedShares ? "Locked — recovery shares still visible" : "Locked — secrets cleared",
          description: sparedShares
            ? `${cleared} Your recovery shares are still on screen — they cannot be shown again, so only you can dismiss them. Your settings are unchanged.`
            : keptText
              ? `${cleared} Your encrypted backup is still on the Encrypt tab, so you can save it. Your settings are unchanged.`
              : `${cleared} Your settings are unchanged.`,
        });
    };

    // A sleeping device may deliver a key or tap before the next timer
    // tick. Check the old deadline before allowing that event to renew it.
    const bump = () => {
      if (!working() && remainingMs(idleDeadlineRef.current) <= 0) lockNow();
      else idleDeadlineRef.current = deadlineAfter(idleMs);
    };
    activityRef.current = bump;
    const events = ["pointerdown", "keydown", "wheel", "touchstart"] as const;
    for (const event of events) {
      window.addEventListener(event, bump, { passive: true });
    }

    const id = setInterval(() => {
      // An operation in progress is the user waiting on this tab, not a tab
      // left alone. A container may ask for minutes of derivation (the §6
      // ceiling measured at 315 s), and the lock used to fire in the middle:
      // it cancelled the unlock the user was sitting through and wiped the
      // password they had just typed. The idle clock starts when it finishes.
      if (working()) {
        idleDeadlineRef.current = deadlineAfter(idleMs);
        setLockSecondsLeft(null);
        return;
      }
      const left = Math.ceil(remainingMs(idleDeadlineRef.current) / 1000);
      if (left <= 0) {
        lockNow();
        return;
      }
      setLockSecondsLeft(left <= LOCK_WARN_SECONDS ? left : null);
    }, 1000);

    // The interval above is the lock's clock, and a hidden tab does not keep
    // one: browsers throttle background timers to once a minute and freeze a
    // tab in the back-forward cache outright, so a secret left in a hidden
    // tab outlived its deadline by as long as the tab stayed hidden.
    // A short tab switch only masks the draft. On return from suspension
    // check the old deadline before a busy timer can extend it.
    const onVisibility = () => {
      if (document.visibilityState !== "visible") return;
      // A deferred render can leave the expired draft in the first frame
      // after a return. Finish the wipe before visibility or focus returns.
      if (remainingMs(idleDeadlineRef.current) <= 0) flushSync(() => lockNow());
    };
    // Navigation ends the session even during a derivation. Commit the wipe
    // before suspension and cover a restored page that missed pagehide.
    const onPageHide = () => flushSync(() => lockNow(true));
    const onPageShow = (event: PageTransitionEvent) => {
      if (event.persisted) onPageHide();
    };
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("focus", onVisibility);
    window.addEventListener("pagehide", onPageHide);
    window.addEventListener("pageshow", onPageShow);

    return () => {
      activityRef.current = null;
      for (const event of events) window.removeEventListener(event, bump);
      document.removeEventListener("visibilitychange", onVisibility);
      window.removeEventListener("focus", onVisibility);
      window.removeEventListener("pagehide", onPageHide);
      window.removeEventListener("pageshow", onPageShow);
      clearInterval(id);
    };
  }, [hasSecretsToLock, clearSensitiveState, toast, idleMs, idleMinutes, audioWorking]);

  const handleModeChange = useCallback((newMode: string) => {
    // Held off while a streamed encrypt closes its file: see `committingRef`.
    // The commit takes moments, and the tab is still there afterwards.
    if (committingRef.current) return;
    setWorkspacePage("workbench");
    if (newMode === mode) return;
    setMode(newMode as Mode);
    setSeedDialog(null);
    setSeedConfirmedPhrase(null);
    // The Tools tab has no shared state with encrypt/decrypt — resetting
    // would only wipe an in-progress form when the user peeks at Tools.
    if (newMode === "tools") return;
    // And the peek has two halves. Skipping the reset on the way *in* was
    // not enough: coming back out was an ordinary mode change, so Encrypt,
    // Tools, Encrypt still wiped the secret and password the first half had
    // just spared. Returning to the form Tools was opened from is not a mode
    // change; going anywhere else still is.
    const returning = mode === "tools" && newMode === formModeRef.current;
    formModeRef.current = newMode as Mode;
    if (!returning) {
      resetState();
      setGuideScreen("content");
    }
    // Section 06e. Back on the Encrypt tab with a backup it made: put its
    // container back in the output box and the form back on its input type,
    // so the receipt reads as it did rather than as "changed since".
    const kept = createdRef.current;
    if (!returning && newMode === "encrypt" && kept) {
      setInputType(kept.inputType);
      if (kept.armored) setOutputText(kept.armored);
    }
  }, [mode, resetState]);
  
  /**
   * Carry the recovered result to the Encrypt tab as its input, and let the
   * ordinary seal write today's format. Deliberately not a one-click
   * re-encrypt: the password was cleared on success (U13) and the plaintext
   * buffer erased, so a silent re-seal would have to keep both. Recovered
   * text is already on screen, so it travels; a recovered file was
   * downloaded and is not kept, so the owner is asked to choose it.
   *
   * The mode change resets the form (as every tab change does), so what is
   * carried is set after it; React applies the updates in order.
   */
  const startReseal = useCallback(() => {
    const kind = inputType;
    const carried = kind === "text" ? outputText : null;
    handleModeChange("encrypt");
    setInputType(kind);
    if (carried !== null) setTextSecret(carried);
    setResealNotice(kind);
  }, [inputType, outputText, handleModeChange]);

  /**
   * @returns false when the switch was not made as asked: a streamed encrypt
   *   was committing, or the text could not be read into the Seed Phrase grid
   *   (see below), in which case the form is left in Text mode, text intact.
   */
  const handleInputTypeChange = useCallback((newType: InputChoice): boolean => {
      // As in handleModeChange: not while a streamed encrypt commits its file.
      if (committingRef.current) return false;
      // Seed Phrase mode reads the text before anything else changes. The text
      // is a phrase the cells will show and the status line will vouch for, so
      // it is read the way a paste into the grid is read, by its numbers or
      // not at all. A text whose order cannot be told (a two-column list
      // copied row by row, with a label this cannot read) used to lose its
      // numbers here and land in the cells in clipboard order, and for some
      // phrases that order passes the checksum, so "Checksum matches" was said
      // of a phrase that was not the one on the page, and the text was
      // rewritten to it. Refused, the grid does not open and nothing is
      // rewritten: the form stays in Text mode with the text untouched, the
      // notice under the box says why, and nothing the text held is lost.
      let seedWordsRead: string[] | null = null;
      let seedRefused: string | null = null;
      if (newType === 'seed') {
        const read = seedWordsFromText(textSecret);
        if (read.kind === 'words') seedWordsRead = read.words;
        else seedRefused = `The Seed phrase grid was not opened, and the text is unchanged. ${read.message}`;
      }
      // Refused where the form already is, the switch is not made at all: the
      // notice goes up and nothing else moves. The rest of this function is
      // the reset an input switch does (it ends a running operation, empties
      // the output and, on Encrypt, drops the receipt and the backup), and none
      // of that belongs to a switch that did not happen: a refusal from Text
      // used to throw away the backup the user was looking at, and a seal in
      // flight, and left them on the Text box they were already on.
      if (seedRefused !== null && inputType === 'text' && !seedMode) {
        setTextInputRejected(seedRefused);
        return false;
      }
      // Refused from the File input, the switch goes to Text, where the text
      // and the notice are. That one is a real switch, and resets as one.
      const target: InputChoice = seedRefused !== null ? 'text' : newType;
      // Same reasoning as resetState: an operation started against File mode
      // must not deliver its result into Text mode. This was the reproducible
      // half of the bug — switch input type mid-derivation and the finished
      // operation announced "Success!" on a panel that had never run it.
      opSeqRef.current++;
      cancelAllCryptoWork();
      setIsLoading(false);
      // A streamed decrypt waiting to be saved belongs to File mode; the
      // terminate above ended the worker's half of it.
      setPending(null);
      setSavedDecrypt(null);
      setInputType(target === 'file' ? 'file' : 'text');
      // Seed Phrase mode is the text input in another editor. Entering it
      // takes whatever the textarea held into the cells, and writes the
      // cleaned words back to `textSecret` at once, the same write the grid
      // makes on every edit. The cells are what the user sees and the status
      // line vouches for; `textSecret` is what gets sealed. Deriving one
      // without rewriting the other left a phrase pasted with stray
      // whitespace, newlines or numbering showing a clean grid and a matching
      // checksum while the raw string went into the container. An empty
      // textarea yields empty cells and an empty secret, so nothing is
      // invented. Leaving seed mode needs nothing: the cells wrote the joined
      // words back on every change.
      const seed = target === 'seed';
      setSeedOverflow(null);
      setSeedMode(seed);
      setSeedDialog(null);
      // Entering or leaving the grid asks for a checksum confirmation again.
      setSeedConfirmedPhrase(null);
      if (seed && seedWordsRead) {
        const cleaned = seedWordsRead.filter(Boolean).join(' ');
        setSeedWords(seedWordsRead);
        setTextSecret(cleaned);
        // The cleaning is lossy for anything that is not a seed phrase (digits,
        // punctuation, case, words past 24). Keep what was typed so that
        // leaving the mode can give it back. A second entry while already
        // holding one must not replace the original with its own cleaned copy.
        setPreSeedText((held) =>
          held ?? (cleaned === textSecret ? null : { original: textSecret, cleaned })
        );
      } else if (preSeedText !== null) {
        // Leaving seed mode: if the secret is still exactly what entry wrote,
        // the grid was not changed in substance and the textarea gets back
        // what was typed. If it differs the cells' words are the secret now.
        // Either way the held copy ends here.
        if (textSecret === preSeedText.cleaned) setTextSecret(preSeedText.original);
        setPreSeedText(null);
      }
      // Clear any previous result when the input type changes. The blur and
      // reveal controls on the decrypted output are scoped to text mode, so
      // carrying outputText across the switch would render a decrypted
      // secret fully visible with no way to re-hide it.
      setOutputText('');
      setShowDecryptedText(false);
      setDecryptInfo(null);
      setSlotTableWarning(false);
      setIsDecryptedQrModalOpen(false);
      setIsDecryptedQrRevealed(false);
      setDecryptedQrStatus({ kind: "idle" });
      // Section 06e. On the Encrypt tab an input switch is a new form, so the
      // backup goes. On the Decrypt tab it is someone testing that backup, and
      // the backup stays.
      if (formModeRef.current === "encrypt") {
        setSealedPeek(null);
        setReceipt(null);
        setCreated(null);
        dispatchWorkflow({ type: "cleared" });
      }
      // A rehearsal this switch disowned would otherwise say "Opening…" for
      // good: its completion path is now stale and writes nothing.
      setRehearsal((r) => (r.kind === "running" ? { kind: "idle" } : r));
      setWipeAck(false);
      // The notice under the Text box, set with the switch so that from File
      // mode it is there when the box appears. A switch that was made takes
      // down any earlier one: it was about the text as it stood before.
      setTextInputRejected(seedRefused);
      return seedRefused === null;
  }, [textSecret, preSeedText, inputType, seedMode, setPending]);

  /**
   * A backup is on screen and no export (download, print, save) has been started
   * from it. The cross-tab update guard and the S-06 input-switch question
   * below both read it. A File-mode backup has
   * `onScreen` false (it was written to a file as it was sealed) and a seal that
   * is still running is not in the "created" phase, so neither counts.
   */
  const unexportedBackup =
    workflow.phase === "created" && receipt?.onScreen === true && workflow.exports.length === 0;

  /**
   * S-06. A backup made in Text or Seed phrase mode lives only on this page:
   * the seal cleared the text and the password, so the container in the output
   * box is the one copy until it has been taken off. An input switch on the
   * Encrypt tab discards it (section 06e), so a switch that would do that to a
   * backup nobody has exported waits for an answer.
   *
   * "Exported" is the workflow's own ledger: a download, a print or a saved
   * file has been started from this backup (`exports`). That is what the page
   * can know, and no more: the browser does not say whether a file was kept or
   * a sheet printed. Nothing else counts. Copying is out because the page
   * tries to overwrite the clipboard later and a paste is not a saved file;
   * the QR picture, the self-extracting page and a verify on the Decrypt tab
   * are not recorded as exports, so they do not count either. When in doubt the
   * answer is to ask.
   *
   * A File-mode backup has `armored` empty (it was written to a file as it was
   * sealed), so there is nothing on screen to lose and no question. A seal that
   * is still running has no backup yet: starting it cleared the last one.
   */
  const unexportedBackupOnScreen = mode === "encrypt" && unexportedBackup;

  /**
   * The question, while it is open. `resume` is the switch that was asked for,
   * run unchanged on "Switch" and dropped on anything else. `opener` is the
   * control that was pressed, so focus can go back to it.
   */
  const [inputSwitchAsk, setInputSwitchAsk] = useState<{
    label: string;
    opener: HTMLElement | null;
    resume: () => void;
  } | null>(null);
  // The question has no meaning once the backup is gone (a wipe clears it) or
  // the tab has changed, and answering it then would switch a form nobody asked
  // to switch. The idle lock does not close it: the lock keeps an unsaved Text
  // backup, so the question stands and its answers still work.
  useEffect(() => {
    if (inputSwitchAsk && !unexportedBackupOnScreen) setInputSwitchAsk(null);
  }, [inputSwitchAsk, unexportedBackupOnScreen]);
  const cancelInputSwitch = useCallback(() => setInputSwitchAsk(null), []);
  const confirmInputSwitch = useCallback(() => {
    const ask = inputSwitchAsk;
    setInputSwitchAsk(null);
    ask?.resume();
  }, [inputSwitchAsk]);

  /**
   * Would a switch to the Seed phrase grid be refused with the form staying
   * where it is, because the Text box holds a list the grid cannot place? Such
   * a switch is not a switch: `handleInputTypeChange` shows the notice and
   * changes nothing else. So it must not ask the question below either, whose
   * answer would change nothing, and it must be answered before a backup is
   * lost to it, not after. The same read `handleInputTypeChange` makes, and
   * only where that one refuses in place (a refusal from File is a real switch
   * to Text, and there is no backup on screen to ask about there).
   */
  const seedSwitchRefused = useCallback(
    (newType: InputChoice) =>
      newType === 'seed' && inputType === 'text' && !seedMode && seedWordsFromText(textSecret).kind === 'refused',
    [inputType, seedMode, textSecret]
  );

  /**
   * What the input pills call. A press that is a real switch and would discard
   * an unexported backup asks first; every other press goes straight through,
   * a press the Seed phrase grid will refuse included (above). The question is
   * asked before the read, and the read is the one `handleInputTypeChange`
   * makes when the answer is "switch", over the same text, since the question
   * is modal. `handleInputTypeChange` itself stays unguarded: openInheritance,
   * the doors and the Decrypt side call it straight after a mode change, when
   * its closure still holds the previous mode's input type, and none of them
   * can reach it with an unexported backup on screen (see the callers).
   */
  const requestInputTypeChange = useCallback((newType: InputChoice, opener: HTMLElement | null = null) => {
    if (unexportedBackupOnScreen && !seedSwitchRefused(newType)) {
      setInputSwitchAsk({
        label: newType === 'seed' ? 'Seed phrase' : newType === 'file' ? 'File' : 'Text',
        opener,
        resume: () => handleInputTypeChange(newType),
      });
      return;
    }
    handleInputTypeChange(newType);
  }, [unexportedBackupOnScreen, seedSwitchRefused, handleInputTypeChange]);

  /**
   * Loading another backup ends one opened and waiting to be saved: the save
   * would write the old backup's contents under a page now showing the new
   * one. The worker drops the session and erases what it held.
   */
  useEffect(() => {
    const pending = pendingSaveRef.current;
    if (pending && pending.file !== file) {
      setPending(null);
      discardOpenedFile();
    }
  }, [file, setPending]);

  /**
   * Decrypt-side QR scan: turn one or more QR images into the encrypted text
   * they carry, then hand that text to the same routing a paste gets.
   *
   * A Keymaker QR encodes exactly what the Decrypt text box already accepts:
   * a `keym2:` armor string, a `KMPART2:`/`KMPART1:` paper part, or a
   * `KMSHARE2:`/`KMSHARE1:` share.
   * So this decodes image to string and lets `handleTextSecretChange` decide
   * what the string is. Several parts are joined with newlines, in the order
   * the files were given, which is the shape `decodePaperParts` reassembles.
   *
   * Switching to Text mode is deliberate: the recovered container has to be
   * visible above the password, and the reveal/blur controls the output uses
   * only exist in text mode.
   */
  /**
   * Route scanned QR text to the box that can use it. From image files, which
   * are decoded here, or from codes the camera already read (`fromCamera`),
   * which take exactly the same path from that point on.
   */
  const handleQrImageFiles = useCallback(async (files: readonly File[], fromCamera?: readonly string[]) => {
    if (files.length === 0 && !(fromCamera && fromCamera.length > 0)) return;
    const scan = ++scanGeneration.current;
    setQrScanBusy(true);
    // The same staleness rule every other async path here follows. Decoding a
    // large photo takes a moment, and a tab switch or Wipe now in that moment
    // moves opSeqRef: the result then belongs to a form that no longer exists,
    // and writing it would put a container into the Encrypt field, or undo
    // the wipe the user just asked for.
    const seq = opSeqRef.current;
    try {
      const texts = fromCamera ? [...fromCamera] : await decodeQrImages(files);
      if (scan !== scanGeneration.current || opSeqRef.current !== seq) return;
      // A printed backup opened without the password is container parts *and*
      // share strips, and the person opening it photographs all of it. Each
      // string goes to the box that can use it: shares to the shares box,
      // everything else to the container box. Joining them all into the
      // container box instead failed the whole set as one bad paste, and a
      // strip scanned on its own was only ever told it was in the wrong place.
      // The printed strips carry a QR precisely so this path exists.
      const shares = texts.filter(isShareText);
      // The same code read twice is one code. Strips that each carry the
      // backup put the same container symbol in every photo, and handing
      // the reassembler that symbol twice made it refuse the set as
      // "supplied twice". Shares are de-duplicated by mergeScannedShares.
      const rest = [...new Set(texts.filter((t) => !isShareText(t)))];
      // Checked before any state changes, so a refused set leaves the form
      // exactly as it was.
      const merged = shares.length > 0 ? mergeScannedShares(shareInput, shares) : null;
      const rejection = merged ? shareInputRejection(merged.text) : null;
      if (rejection) throw new QrDecodeError(rejection);

      // Only a container needs text mode. Shares scanned while a .keym file
      // is selected in File mode belong beside that file, and switching mode
      // would drop the very container they are meant to open.
      if (rest.length > 0 && inputType !== 'text') handleInputTypeChange('text');
      if (merged) {
        // Shares and a passkey are exclusive unlock paths; see the toggle.
        setUsePasskey(false);
        setUseShares(true);
        setShareInputRejected(null);
        setShareInput(merged.text);
      }
      // Whether the container box took what was scanned. A lone paper part,
      // or a set with a page missing, is kept in the box with a note naming
      // the problem, and the toast must not then say to type the password.
      const beforeText = opSeqRef.current;
      const accepted = rest.length > 0 ? await handleTextSecretChange(rest.join("\n"), scan) : true;

      if (scan !== scanGeneration.current || opSeqRef.current !== beforeText) return;
      const title = fromCamera
        ? `${texts.length} code${texts.length === 1 ? "" : "s"} read by the camera`
        : files.length === 1
          ? "QR image scanned"
          : `${files.length} QR images scanned`;
      if (!accepted) {
        toast({
          title,
          description: "It is not a complete backup yet. The note under the box says what is missing.",
          variant: "destructive",
        });
      } else if (!merged) {
        toast({
          title,
          description:
            "The encrypted text is in the box below. Type the password to open it.",
        });
      } else {
        const where =
          merged.added === 0
            ? "Every share scanned was already in the recovery-shares box."
            : `${merged.added} recovery ${merged.added === 1 ? "share is" : "shares are"} now in the recovery-shares box` +
              (merged.repeated > 0 ? ` (${merged.repeated} scanned twice, counted once).` : ".");
        const next =
          rest.length > 0 || (inputType === 'file' ? !!file : !!textSecret.trim())
            ? " With enough of them no password is needed. If the container needs more, the attempt will simply fail."
            : " The encrypted backup itself goes in the box above: scan or paste it too.";
        toast({ title, description: where + next });
      }
    } catch (e) {
      // A QR that will not read is a scanning problem, never an AEAD one, so it
      // is reported here and never allowed to reach the password path. That is
      // the same discipline the paper-part and self-extract branches keep, for
      // the same reason: a bad scan reported as a decryption failure sends
      // someone to retype a password that was never wrong.
      if (scan !== scanGeneration.current || opSeqRef.current !== seq) return;
      const description =
        e instanceof QrDecodeError
          ? e.message
          : "That image could not be read as a QR code.";
      toast({ title: "Could not read QR", description, variant: "destructive" });
    } finally {
      if (scan === scanGeneration.current) setQrScanBusy(false);
    }
  }, [inputType, handleInputTypeChange, handleTextSecretChange, toast, shareInput, textSecret, file]);

  /** Is this file an image, and so a QR to scan rather than a container to open?
   *  MIME first, extension as the fallback for a drag that carried no type. */
  const isImageFile = useCallback((f: File) => {
    return /^image\//.test(f.type) || /\.(png|jpe?g|webp|gif|bmp)$/i.test(f.name);
  }, []);

  /**
   * Which door, if any, describes the form as it stands. Plain text mode is
   * behind no door — it is the power user's path, reached from the pills.
   */
  const currentDoor: Door | null =
    mode === "decrypt"
      ? "open"
      : mode === "encrypt" && inputType === "file"
        ? "file"
        : mode === "encrypt" && inputType === "text" && seedMode
          ? "seed"
          : null;

  /**
   * A door configures; it does not pre-render a form (the anticipation rule).
   * Where the mode changes it goes through `handleModeChange`, so the reset
   * is exactly the reset a tab click does; where only the input changes it
   * goes through `handleInputTypeChange`, likewise. The defaults are the
   * point: a seed phrase suggests shares, because it is the one thing people
   * seal for someone else; a file does not. Pressing the door already pressed
   * is a no-op, so a form in progress is never reset by a stray click.
   */
  const runDoor = useCallback((door: Door) => {
    if (committingRef.current) return;
    setWorkspacePage("workbench");
    if (door === currentDoor) return;
    if (door === "open") {
      if (mode !== "decrypt") handleModeChange("decrypt");
      else if (inputType !== "file") handleInputTypeChange("file");
      return;
    }
    const changingMode = mode !== "encrypt";
    if (changingMode) handleModeChange("encrypt");
    if (door === "seed") {
      if (changingMode) {
        // resetState has just queued the file default; these land after it.
        setInputType("text");
        setSeedMode(true);
        setSeedOverflow(null);
        setSeedWords(emptySeedWords(12));
      } else if (!handleInputTypeChange("seed")) {
        // The text could not be read into the grid, so the door did not open:
        // the form is in Text mode saying why, and its defaults are not applied.
        return;
      }
      setShamirEnabled(true);
    } else {
      if (!changingMode) handleInputTypeChange("file");
      setShamirEnabled(false);
    }
  }, [currentDoor, mode, inputType, handleModeChange, handleInputTypeChange]);

  /**
   * S-06. What the doors call. On the Encrypt tab the seed and file doors are
   * input switches, the same as the pills, and discard the same backup, so
   * they ask first, before anything moves: a "keep" leaves the page where it
   * was, the workspace page included. The open door goes to Decrypt, which
   * keeps the backup, and a door pressed from another tab goes through
   * `handleModeChange`, which puts the kept backup back and never reaches the
   * input switch. Those, and the door already pressed, go straight through.
   */
  const openDoor = useCallback((door: Door, opener: HTMLElement | null = null) => {
    if (committingRef.current) return;
    if (
      unexportedBackupOnScreen && door !== currentDoor &&
      mode === "encrypt" && (door === "seed" || door === "file") &&
      // A seed door the grid will refuse stops in `runDoor` with the notice up
      // and the backup where it was: nothing to ask about (see `seedSwitchRefused`).
      !(door === "seed" && seedSwitchRefused("seed"))
    ) {
      setInputSwitchAsk({
        label: door === "seed" ? "Seed phrase" : "File",
        opener,
        resume: () => runDoor(door),
      });
      return;
    }
    runDoor(door);
  }, [unexportedBackupOnScreen, currentDoor, mode, seedSwitchRefused, runDoor]);

  /**
   * 4.5. Open the inheritance plan. Like a door, it configures the existing
   * form and adds no capability: encrypt mode, recovery shares on, and Advanced
   * open so the k-of-n controls the plan points at are in view. The plan flag is
   * set last, after `handleModeChange` may have queued a reset that clears it,
   * the same ordering `openDoor` relies on to keep its `setShamirEnabled(true)`.
   */
  const openInheritance = useCallback(() => {
    if (committingRef.current) return;
    setWorkspacePage("workbench");
    // The input the Encrypt form will be on once the mode change below has
    // landed. The closure's `inputType` is the one being left, and is the answer
    // only when the form stays where it is: already on Encrypt, or coming back
    // from the Tools peek to an Encrypt form that was never reset (the same
    // `returning` test as `handleModeChange`). From Decrypt, or from Tools over
    // a Decrypt form, the mode change resets the form to File and then puts back
    // the input of a kept backup, if there is one.
    const returning = mode === "tools" && formModeRef.current === "encrypt";
    const landing: InputType =
      mode === "encrypt" || returning ? inputType : (createdRef.current?.inputType ?? "file");
    if (mode !== "encrypt") handleModeChange("encrypt");
    // Text, because step 4 is the paper vault, and the paper vault prints a
    // container that is on screen: a sealed *file* is downloaded instead, so
    // the plan used to open on the one input where its own step 4 could not be
    // followed. Only switched when the form is not landing on Text, since the
    // switch ends a running job and clears a result, the backup just made
    // included. Testing `mode` for this instead erased that backup, and
    // cancelled a seal, whenever the plan was opened from Tools or Decrypt.
    if (landing !== "text") handleInputTypeChange("text");
    setShamirEnabled(true);
    setIsAdvancedOpen(true);
    setInheritanceOpen(true);
  }, [mode, inputType, handleModeChange, handleInputTypeChange]);

  /**
   * @param kind What this picker is for, which decides its ceiling and what a
   *   refusal says. Encrypting caps the *plaintext*; decrypting has to allow
   *   the container, which is larger by the header, salt, nonces and tags.
   *   Sharing one limit meant a file of exactly the maximum size could be
   *   encrypted and then rejected on the way back in — the picker refused the
   *   container before the crypto core, which does allow the overhead, ever
   *   saw it.
   *
   *   The plaintext and container pickers take the largest file any action in
   *   their mode can take in this browser (`pickerLimit`): on the Decrypt tab
   *   that is what Verify only can read, although opening stays at the
   *   in-memory cap. `processData` holds each action to its own limit, with a
   *   message that says which. A key file is read whole, so it keeps the
   *   in-memory cap everywhere.
   */
  const handleFileChange = useCallback((
    e: ChangeEvent<HTMLInputElement> | DragEvent<HTMLElement>,
    setter: (file: File | null) => void,
    kind: "keyfile" | "plaintext" | "container" = "keyfile"
  ) => {
    let selectedFile: File | null = null;
    if ('dataTransfer' in e) { // DragEvent
      selectedFile = e.dataTransfer.files?.[0] || null;
    } else { // ChangeEvent
      selectedFile = e.target.files?.[0] || null;
      if (e.target) {
        e.target.value = "";
      }
    }

    if (!selectedFile) {
        // Cancelling a replacement picker leaves the previous selection intact.
        return;
    }

    try {
      validateAndSanitizeFile(selectedFile);
    } catch (error: any) {
        toast({
            title: "Invalid File",
            description: error.message,
            variant: "destructive",
        });
        setter(null);
        return;
    }
    
    const maxBytes =
      kind === "keyfile" ? MAX_PLAINTEXT_SIZE : pickerLimit(kind === "container" ? "decrypt" : "encrypt", limits);
    if (selectedFile.size > maxBytes) {
      // "Pick a smaller file" is right for a file you are about to encrypt and
      // wrong for one you are trying to open: a backup has no smaller version,
      // and the reference decryptor has no size limit. Same rejection, two
      // completely different next steps. A plaintext's refusal names the limit
      // in this browser and where a larger one is available.
      const caps = { toDisk: saveToDisk, worker: workerAvailable };
      const refusal =
        kind === "container"
          ? verifyTooLarge(caps)
          : kind === "plaintext"
            ? encryptTooLarge(caps)
            : {
                title: "File Too Large",
                description: `Please select a file smaller than ${Math.floor(maxBytes / 1024 / 1024)}MB.`,
              };
      toast({ ...refusal, variant: "destructive" });
      setter(null);
      return;
    }

    setter(selectedFile);
  }, [toast, limits, saveToDisk, workerAvailable]);
  

  const generatePassword = useCallback(() => {
    const charset = PASSWORD_CHARSET;
    const passwordLength = PASSWORD_LENGTH;
    const charsetLength = charset.length;
    // Rejection sampling: discard values that would cause modulo bias.
    // limit is the largest multiple of charsetLength that fits in a Uint32.
    // This is what makes the entropy figure below exact rather than
    // approximate — every character is uniform over the charset.
    const limit = Math.floor(0x100000000 / charsetLength) * charsetLength;
    let newPassword = "";
    while (newPassword.length < passwordLength) {
      const array = new Uint32Array(passwordLength - newPassword.length);
      window.crypto.getRandomValues(array);
      for (let i = 0; i < array.length && newPassword.length < passwordLength; i++) {
        if (array[i]! < limit) {
          newPassword += charset.charAt(array[i]! % charsetLength);
        }
      }
    }
    handlePasswordChange(newPassword);
    // Record that *this* password came from the CSPRNG. Any subsequent typing
    // clears the descriptor (see handlePasswordChange), because the entropy
    // claim only holds for the exact string we generated.
    setGenerated({ kind: "password", bits: PASSWORD_ENTROPY_BITS });
    toast({
      title: "Password generated",
      description: `${passwordLength} random characters — ${PASSWORD_ENTROPY_BITS} bits of entropy.`,
    });
  }, [toast, handlePasswordChange]);

  const generatePassphrase = useCallback(() => {
    const listSize = EFF_LARGE_WORDLIST_SIZE;
    // Rejection sampling, the same shape as generatePassword above and for the
    // same reason: 2^32 is not a multiple of 7,776, so a bare modulus would
    // make the first 4,096 words very slightly likelier than the rest and the
    // figure below would become an upper bound rather than the count.
    const limit = Math.floor(0x100000000 / listSize) * listSize;
    const words: string[] = [];
    while (words.length < PASSPHRASE_WORDS) {
      const array = new Uint32Array(PASSPHRASE_WORDS - words.length);
      window.crypto.getRandomValues(array);
      for (let i = 0; i < array.length && words.length < PASSPHRASE_WORDS; i++) {
        if (array[i]! < limit) {
          words.push(EFF_LARGE_WORDLIST[array[i]! % listSize]!);
        }
      }
    }
    handlePasswordChange(words.join(PASSPHRASE_SEPARATOR));
    setGenerated({
      kind: "passphrase",
      words: PASSPHRASE_WORDS,
      bits: PASSPHRASE_ENTROPY_BITS,
    });
    toast({
      title: "Passphrase generated",
      description: `${PASSPHRASE_WORDS} words from the EFF long list — ${PASSPHRASE_ENTROPY_BITS} bits of entropy.`,
    });
  }, [toast, handlePasswordChange]);


  /** Overwrite the clipboard now and stop the countdown. */
  const clearClipboardNow = useCallback(() => {
    clipboardGeneration.current++;
    clipboardArmedRef.current = false;
    setClipboardDeadline(null);
    void overwriteClipboard();
  }, [overwriteClipboard]);

  const handleCopy = useCallback((textToCopy: string) => {
    if (!textToCopy) return;
    if (clipboardBusyRef.current) {
      toast({ title: "Clipboard busy. Try copying again." });
      return;
    }
    const generation = clipboardGeneration.current;
    writeClipboard(textToCopy).then(() => {
      if (generation !== clipboardGeneration.current) {
        // A wipe, lock or explicit clear happened during the write.
        // The late entry needs an immediate clear, never a new timer.
        void overwriteClipboard();
        return;
      }
      // Says what it can do, not what the user wants to hear.
      //
      // The timer overwrites the *current* clipboard entry, and that is the
      // whole of what a web page is able to reach. Windows Clipboard History
      // (Win+V), macOS clipboard managers, Gboard's history and cloud
      // clipboard sync all keep their own copy, and none of them is
      // addressable — or even detectable — from JavaScript. The previous
      // wording promised the secret would be "overwritten in 60 seconds", full
      // stop, which for anyone with history enabled is a promise the platform
      // breaks: one Win+V and one scroll recovers a seed phrase from a machine
      // its owner had been told was clean.
      toast({
        title: "Copied to clipboard",
        description:
          `Keymaker will try to clear the clipboard in ${clipboardSeconds} seconds, ` +
          `even if you copy something else. It cannot clear clipboard history or synced copies.`,
      });
      clearAttempt.current++;
      // A fresh copy supersedes any clear still pending from the last one:
      // otherwise the next keystroke would wipe the secret just copied.
      setClipboardClearPending(false);
      setClipboardDeadline({ ...deadlineAfter(clipboardSeconds * 1000), seconds: clipboardSeconds });
      clipboardArmedRef.current = true;
    }).catch(() => {
      if (generation === clipboardGeneration.current) toast({ title: "Failed to copy", variant: "destructive" });
    });
  }, [toast, writeClipboard, overwriteClipboard, clipboardSeconds]);

  /**
   * Make a key file and hand it to the person.
   *
   * On Encrypt it is also selected, with the switch left on. It used to
   * download the bytes and select nothing, so with "Use key file" on the form
   * went on sealing with the password alone while the page said "key file".
   * The file that is downloaded and the file that is selected are the one
   * object, so the copy the person stores is the copy that seals.
   *
   * On Decrypt it only downloads. A new key file cannot open a backup that
   * already exists, and selecting it would replace the one the person chose.
   */
  const generateKeyFile = useCallback(() => {
    const keyData = new Uint8Array(64);
    window.crypto.getRandomValues(keyData);
    const generatedKeyFile = new File([keyData], GENERATED_KEY_FILE_NAME, { type: 'application/octet-stream' });
    keyData.fill(0);
    triggerDownload(generatedKeyFile, GENERATED_KEY_FILE_NAME);
    if (mode === 'decrypt') {
      toast({
        title: "Key File Generated",
        description: "Your new key file has been downloaded. The key file selected here is unchanged, and a new one cannot open a backup that already exists.",
      });
      return;
    }
    markGeneratedKeyFile(generatedKeyFile);
    setKeyFile(generatedKeyFile);
    setUseKeyFile(true);
    toast({
      title: "Key File Generated",
      description: `Download requested. Choose the saved ${GENERATED_KEY_FILE_NAME} under Advanced to confirm it before encryption.`,
    });
  }, [toast, mode]);

  /** The selected key file, if this page made it, so a download that did not land can be repeated. */
  const keyFileGenerated = isGeneratedKeyFile(keyFile);
  const downloadKeyFileAgain = useCallback(() => {
    if (keyFile === null || !isGeneratedKeyFile(keyFile)) return;
    triggerDownload(keyFile, GENERATED_KEY_FILE_NAME);
  }, [keyFile]);

  // High-res QR download: renders at 900px (≈3" at 300 DPI) with quiet zone padding
  const hiResQrRef = useRef<HTMLDivElement>(null);

  const handleDownloadQrCode = useCallback(() => {
    if (!hiResQrRef.current) return;
    const hiResCanvas = hiResQrRef.current.querySelector('canvas');
    if (!hiResCanvas) return;

    // Add a quiet zone (padding) around the QR — 4 modules is standard,
    // but we use a generous fixed margin for clean printing
    const PADDING = 60; // ~60px at 900px ≈ a comfortable quiet zone
    const exportCanvas = document.createElement('canvas');
    const ctx = exportCanvas.getContext('2d');
    if (!ctx) return;

    exportCanvas.width = hiResCanvas.width + PADDING * 2;
    exportCanvas.height = hiResCanvas.height + PADDING * 2;

    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, exportCanvas.width, exportCanvas.height);
    ctx.drawImage(hiResCanvas, PADDING, PADDING);

    exportCanvasPng(exportCanvas, "encrypted-qr.png");

    toast({ title: "QR Code downloaded", description: "High-resolution (300 DPI / 1020×1020px)" });
  }, [toast]);

  // Decrypted-QR download: exports a 1024×1024 PNG from a hidden hi-res
  // canvas. The hidden canvas is only mounted while the QR is revealed, and
  // it bakes in a spec-compliant 4-module quiet zone via marginSize={4}.
  const decryptedQrHiResRef = useRef<HTMLDivElement>(null);

  const handleDownloadDecryptedQr = useCallback(() => {
    const srcCanvas = decryptedQrHiResRef.current?.querySelector('canvas');
    if (!srcCanvas) return;

    // qrcode.react scales its canvas by devicePixelRatio, so the physical
    // pixel size varies by display. Normalize to exactly 1024×1024 by
    // drawing onto a fixed-size export canvas (integer downscale of a
    // binary image stays crisp).
    const exportCanvas = document.createElement('canvas');
    exportCanvas.width = 1024;
    exportCanvas.height = 1024;
    const ctx = exportCanvas.getContext('2d');
    if (!ctx) return;
    ctx.imageSmoothingEnabled = false;
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, 1024, 1024);
    ctx.drawImage(srcCanvas, 0, 0, 1024, 1024);

    const isSeed = decryptedQrStatus.kind === 'seed';
    exportCanvasPng(exportCanvas, isSeed ? 'keymaker-seedqr.png' : 'keymaker-qr.png');

    toast({
      title: isSeed ? 'SeedQR downloaded' : 'QR Code downloaded',
      description: '1024×1024 PNG. It encodes your decrypted secret — store it as carefully as the secret itself.',
    });
  }, [toast, decryptedQrStatus.kind]);

  /**
   * Which credentials will open the backup this form is about to write. The
   * inheritance plan, the inspector, the receipt and the worker request all
   * read this one answer; each used to derive its own from the switches, and
   * with "The strips need the password too" on they disagreed.
   */
  const policy: AccessPolicy = useMemo(
    () =>
      accessPolicy({
        keyFile: useKeyFile && keyFile !== null,
        shares: shamirEnabled ? { threshold: shamirThreshold, count: shamirCount } : null,
        sharesNeedPassword,
        passkey: passkeyEnabled,
      }),
    [useKeyFile, keyFile, shamirEnabled, shamirThreshold, shamirCount, sharesNeedPassword, passkeyEnabled]
  );

  // One gate for guided progress, the button and submission itself. Switching
  // editors keeps the draft, so it must not bypass a Compact comparison.
  const seedPhrase =
    bip39 !== null && seedWords.every((w) => w !== "" && bip39.isBip39Word(w))
      ? seedWords.join(" ")
      : null;
  const seedSeal = seedSealState(seedPhrase, seedChecksum, seedConfirmedPhrase, compactSeed);
  const seedIncomplete = mode === "encrypt" && inputType === "text" && (seedMode
    ? seedOverflow !== null || seedSealBlocked(seedSeal) || textSecret !== seedPhrase
    : compactSeed);

  const checkingSavedFile = guided && mode === "decrypt" && verifyOnly &&
    inputType === "file" && created?.inputType === "file" && receipt?.onScreen === false;
  const processData = useCallback(async () => {
    // Reentrancy guard.
    //
    // The Process button disables itself while `isLoading`, but that only
    // covers the button. Keyboard submit, a double-fire, or any future caller
    // reaches this function directly, and a second derivation racing the first
    // produces exactly the state corruption the sequence guard below exists to
    // prevent — so refuse at the door as well.
    if (isLoading || gateWaitRef.current) return;
    if (shareError || seedIncomplete) return;

    // Claim this operation's sequence number.
    //
    // Everything after an `await` here runs in a world that may have moved on:
    // the user can switch tab, switch File/Text, or start typing a new password
    // while Argon2id is grinding for several seconds. When that happened, the
    // stale operation still ran its completion path — writing output and firing
    // a "Success!" toast onto whichever tab was now showing, and, worst of all,
    // hitting the `setPassword('')` in its `finally` and wiping a password the
    // user had typed in the meantime.
    //
    // `resetState` and every mode/input switch bump this counter, so a stale
    // operation can detect that it no longer speaks for the UI and fall silent.
    const opId = ++opSeqRef.current;
    const isStale = () => opSeqRef.current !== opId;

    // This operation has not been priced yet. Without the reset, a previous
    // slow container's notice would still be in state, and the render gate is
    // only `isLoading` — so the next unlock, however cheap, would display the
    // last one's warning while it ran.
    setUnlockCostNotice(null);

    let mutablePassword = password;
    // Set when a legacy IttyBitz container is opened, so the completion toast
    // can mention it (see below).
    let legacyNotice = false;

    // "Use key file" is on and no file is chosen: sealing now would write a
    // backup the password alone opens, under a form that says otherwise. The
    // button is disabled for this too; this is the guard for every route that
    // does not go through the button.
    if (keyCheckRequired) {
      toast({ title: "Confirm the saved key file", description: "Choose your saved key file under Advanced before encrypting." });
      return;
    }
    if (mode === 'encrypt' && useKeyFile && keyFile === null) {
      toast({
        title: "Key File Required",
        description: KEY_FILE_MISSING_NOTICE,
        variant: "destructive",
      });
      return;
    }

    const hasInput = inputType === 'file' ? !!file : !!textSecret;
    if (!hasInput) {
      toast({
        title: `Missing ${inputType === 'file' ? 'File' : 'Text'}`,
        description: `Please provide a ${inputType} to process.`,
        variant: "destructive",
      });
      return;
    }
    // §4.6. Shares are a credential in their own right on the decrypt side —
    // an heir has no password, which is the entire point of the feature. This
    // guard predates share sets and would have made the inheritance path
    // unreachable while every control leading to it looked live.
    const suppliedShares =
      mode === "decrypt" && useShares ? shareLines : [];
    // §4.7 joins §4.6 in the same guard, for the same reason: someone unlocking
    // with a passkey has no password either, and the credential does not exist
    // yet at this point — it is produced by tapping the key further down.
    const unlockingWithPasskey = mode === "decrypt" && usePasskey;

    /**
     * The single exit for a successful operation.
     *
     * Every success path has to erase the plaintext buffer and drop the
     * credentials that opened it, and three paths were doing that three
     * different amounts. Verify-only zeroed the buffer and left the password
     * and the pasted shares sitting there. The non-UTF-8 path — added to stop
     * plaintext being mangled — returned before all of it, so the one branch
     * whose entire purpose is handling raw plaintext carefully was the branch
     * that left the plaintext un-zeroed.
     *
     * The buffer is a parameter rather than a captured variable so this can be
     * declared before `resultBuffer` is assigned, and so no path can call it
     * having forgotten which buffer it meant.
     */
    const finishOperation = (
      // null on the verify path, where no plaintext ever reached this thread.
      buffer: ArrayBuffer | null,
      // null on the encrypt side: the receipt is the announcement there.
      notice: { title: string; description: string } | null
    ) => {
      // Best-effort erase now that the contents have been handed off: Blob
      // construction copies the bytes, and the decoded string and base64
      // output are separate allocations. Matters most on decrypt, where this
      // held the plaintext.
      if (buffer) new Uint8Array(buffer).fill(0);

      // B1: an operation the user has moved on from announces nothing and
      // wipes nothing. The erase above is unconditional because the buffer is
      // ours either way; everything below touches UI the user may have
      // refilled since.
      if (isStale()) return;
      if (notice) toast(notice);

      // §4.6. Shares that have done their job are still password-equivalent,
      // and an heir who has just recovered a container has no reason to leave
      // k of them in a textarea.
      if (suppliedShares.length > 0) setShareInput('');

      // U13. Success only. A failed attempt keeps what was typed, because
      // retyping a 24-character password after a typo is the pressure that
      // pushes people towards shorter ones — and a wrong password is not the
      // secret anyway. The exposure window stays bounded by the auto-lock and
      // the panic wipe.
      setPassword('');
    };
    if (!mutablePassword && suppliedShares.length === 0 && !unlockingWithPasskey) {
        toast({
          title: mode === "decrypt" && useShares ? "Shares Required" : "Password Required",
          description:
            mode === "decrypt" && useShares
              ? "Paste at least the number of shares the container needs, one per line."
              : "Please provide a password.",
          variant: "destructive",
        });
        return;
    }


    if (mode === "encrypt" && !meetsPasswordPolicy(mutablePassword, generated !== null)) {
        toast({
          title: "Weak Password",
          description: "Use at least 24 characters with mixed character classes, or a 4+ word passphrase (diceware-style).",
          variant: "destructive",
        });
        return;
    }

    // Each action's own limit in this browser (`fileLimits`). The picker took
    // the largest any action in this mode can take, so this is where a file
    // the chosen action cannot take is refused, before anything is cleared,
    // read or derived. Asked again here rather than read from state, so a
    // worker that has since failed is not offered a stream.
    // (`workerAvailable` is not asked: it only ever turns false after the
    // client has given up, which `workerKnownUnavailable` already says, and
    // reading the state here would change this callback every time a verdict
    // arrives, which the wait below reads as the form having changed.)
    const caps = { toDisk: canSaveToDisk(), worker: !workerKnownUnavailable() };
    const actionLimits = fileLimits(caps);
    const fileSize = inputType === 'file' && file ? file.size : 0;
    // Chromium streams only above the in-memory cap. At or below it the
    // existing path runs unchanged in every browser.
    const streamEncrypt = mode === 'encrypt' && fileSize > MAX_PLAINTEXT_SIZE;
    if (mode === 'encrypt' && fileSize > actionLimits.encrypt) {
      toast({ ...encryptTooLarge(caps), variant: "destructive" });
      return;
    }
    // A streamed encrypt opens the save dialog next, and a file chosen there
    // may be emptied before a job that cannot run is refused. So only a worker
    // that has answered a probe gets that far.
    //
    // Where none has (the page threw its idle worker away on a tab round trip,
    // a File/Text switch, a Stop or an auto-lock, or it is still starting one)
    // this press starts or joins the probe and waits up to SAVE_DIALOG_WAIT_MS
    // for it. That is the only await before the dialog, and it is bounded
    // because the dialog needs this click's transient activation (see the
    // constant). A page that proved its worker at load, the usual case, takes
    // no wait at all: `workerProvenNow()` is already true.
    //
    // Whatever happens during the wait, the press decides on what is true
    // after it, not on what was true when it began, and opens nothing and
    // reads nothing unless the worker has answered and the form is the one
    // that was pressed.
    if (streamEncrypt && !workerProvenNow()) {
      const formVersion = formVersionRef.current;
      gateWaitRef.current = true;
      let proven = false;
      try {
        proven = await waitForWorkerProven(SAVE_DIALOG_WAIT_MS);
      } finally {
        gateWaitRef.current = false;
      }
      // A wipe, the auto-lock, a tab or an input switch moved the counter
      // while this waited (Stop is not on screen until a job runs). Each says its own piece; this press, and
      // above all its toast, belong to a screen that is no longer there.
      // Or the person left the Encrypt view for Workspace, Recovery or Docs.
      // A dialog over that page would answer a press they can no longer see.
      if (isStale() || workspacePageRef.current !== "workbench") return;
      // The file, the password or another setting changed while this waited,
      // and everything below reads the old ones. Checked before the worker's
      // answer, because it is true whatever the worker did, and the toast
      // below says the password and file are still here.
      if (formVersionRef.current !== formVersion) {
        toast({
          title: "Nothing was saved",
          description:
            "The form changed while Encrypt File was waiting for the background worker, so nothing was " +
            "chosen and nothing was read. Press Encrypt File again.",
        });
        return;
      }
      if (!proven || !workerProvenNow()) {
        if (workerKnownUnavailable()) {
          // The probe settled against the worker during the wait: the page's
          // refusal is the true answer, with the limits it now has.
          toast({
            ...encryptTooLarge({ toDisk: canSaveToDisk(), worker: false }),
            variant: "destructive",
          });
        } else {
          toast({
            title: "Nothing was saved",
            description:
              "This page is starting the background worker that large files need, " +
              "so nothing was chosen and nothing was read. Press Encrypt File again in a moment. " +
              "Your password and file are still here.",
          });
        }
        return;
      }
    }
    if (mode === 'decrypt' && fileSize > actionLimits.decryptOpen) {
      const refusal = !verifyOnly
        ? decryptOpenTooLarge(caps)
        : fileSize > actionLimits.verify
          ? verifyTooLarge(caps)
          : null;
      if (refusal) {
        toast({ ...refusal, variant: "destructive" });
        return;
      }
    }

    // The name a File-mode backup is written under, by download or by the
    // save dialog.
    const outName = obscureFilename
      ? `keymaker-${randomFilenameSuffix()}.keym`
      : `${file?.name ?? "backup"}.keym`;

    /**
     * A streamed encrypt's file. The save dialog is the FIRST thing awaited
     * after the click: it needs the click's transient activation, which
     * Chromium keeps for a few seconds and loses by six, so nothing that can
     * take time (the key file, the Argon2id notice, a passkey tap, the
     * derivation) may come before it. Cancelling it costs nothing: no key is
     * derived and the password stays.
     */
    let target: SaveTarget | null = null;
    if (streamEncrypt) {
      try {
        target = await chooseSaveTarget(outName);
      } catch (error) {
        if (!isStale()) {
          toast({
            title: "Nothing was saved",
            description: error instanceof SaveFailed ? error.message : SAVE_PICKER_FAILED,
            variant: "destructive",
          });
        }
        return;
      }
      if (!target) {
        if (!isStale()) {
          toast({
            title: "Nothing was saved",
            description: "No file was chosen, so nothing was encrypted. Your password and file are still here.",
          });
        }
        return;
      }
      if (isStale()) {
        // The writable belongs to this operation, stale or not.
        await target.abort();
        return;
      }
      streamingSaveRef.current = opId;
      streamingKindRef.current = "encrypt";
      setSaveProgress(0);
    }

    setFileActivity(null);
    setRestoredSource(null);
    const onWriteStage = guided ? (stage: WriteStage) => {
      if (!isStale()) setFileActivity(stage);
    } : undefined;
    // In the guided read-back, the file and credentials share one form.
    // Only a job that passed validation may replace it with the result view.
    if (checkingSavedFile) setGuideScreen("review");
    setIsLoading(true);
    setProcessError(null);
    setOutputText('');
    setShowDecryptedText(false);
    setDecryptInfo(null);
    setSlotTableWarning(false);
    setResealOffer(null);
    setResealNotice(null);
    setVerifyResult(null);
    setDecryptedQrStatus({ kind: "idle" });
    // A new operation ends a streamed decrypt waiting to be saved, here and
    // in the worker, even if this one fails before it reaches the worker.
    if (pendingSaveRef.current) discardOpenedFile();
    setPending(null);
    setSavedDecrypt(null);
    if (mode === 'encrypt') {
      // Section 06e. The Encrypt side's own state; a verify on the Decrypt tab
      // used to clear the header of the backup it was testing.
      setSealedPeek(null);
      setCreated(null);
      // Section 06. The output this receipt described was cleared on the line
      // above, so the receipt goes with it, and with it the rehearsal of that
      // backup. Left standing, it described a container no longer on screen,
      // through a run, a Stop and a failure, and its Print, Download and
      // Rehearse buttons did nothing because the output they act on was gone.
      setReceipt(null);
      setRehearsal({ kind: "idle" });
      dispatchWorkflow({ type: "job-started", job: opId });
    }

    // Verify-only is a decrypt-side control; it must not silently apply to an
    // encrypt run if the user toggles it and then switches mode.
    const verifying = mode === 'decrypt' && verifyOnly;
    // Section 06d. What this verify checks, taken before any await, so the
    // result can say when the form no longer holds it.
    const checkedInput: VerifiedInput<File> = {
      inputType: inputType === 'file' ? 'file' : 'text',
      file,
      text: inputType === 'file' ? '' : textSecret,
      keyFile,
      useShares,
      usePasskey,
    };

    // The three buffers this operation owns until the worker takes them: the
    // plaintext (or the container), the key file, and a passkey's PRF output.
    // Declared out here so the `finally` can reach them. On the way to the
    // worker call there are stale-returns and awaits that throw — the
    // passkey prompt being dismissed is the routine one — and each of those
    // exits used to drop the buffers un-erased: the worker erases what it is
    // handed, and the fallback erases what it runs, but nothing erased a
    // buffer the worker never received. A buffer that did reach the worker
    // was transferred and is detached here, so erasing it again costs nothing.
    let inputBuffer: ArrayBuffer | null = null;
    let keyFileBuffer: ArrayBuffer | null = null;
    let prfOutput: Uint8Array | null = null;

    try {
      keyFileBuffer = keyFile ? await keyFile.arrayBuffer() : null;

      let resultBuffer: ArrayBuffer;

      if (mode === 'encrypt') {
        const kdf: KdfParams =
          kdfChoice === "argon2id"
            ? {
                kdf: KdfId.ARGON2ID,
                params: {
                  timeCost: argonTimeCost,
                  memoryKiB: argonMemoryMiB * 1024,
                  parallelism: argonParallelism,
                },
              }
            : { kdf: KdfId.PBKDF2, params: { iterations: 1_000_000 } };

        // A main-thread Argon2id derivation freezes the tab.
        //
        // hash-wasm derives synchronously, so with no Worker it blocks the
        // event loop for the whole run — the spinner does not animate and the
        // Stop button never renders, because React cannot paint. The work is
        // not lost and the container is identical; the tab is simply gone for
        // the duration, which at the §6 ceiling is minutes.
        //
        // Said beforehand rather than fixed by quietly lowering the cost. The
        // KDF and its parameters are the user's choice, and silently writing a
        // weaker backup than the one they asked for is the trade this project
        // does not make. PBKDF2 needs no warning: WebCrypto keeps it
        // off-thread even in the fallback.
        //
        // Not for a streamed encrypt: it has no page-thread fallback, and
        // refuses with a typed error if the worker is missing.
        if (kdf.kdf === KdfId.ARGON2ID && !target) {
          const { workerWillBeUsed } = await import("@/lib/crypto-client");
          if (!(await workerWillBeUsed()) && !isStale()) {
            setUnlockCostNotice(
              "This browser could not start the background worker, so Argon2id will run " +
                "on the page's own thread. The tab will stop responding until it finishes — " +
                "there is no Stop button while that happens. Nothing is wrong and nothing " +
                "is lost; it will come back on its own."
            );
            // Before, not during. The next few statements end in a synchronous
            // derivation that owns the event loop, so this is the last moment
            // the browser can draw anything at all.
            await paintedFrame();
          }
        }

        // A streamed encrypt never holds the file: the worker reads it a chunk
        // at a time.
        const encoder = new TextEncoder();
        if (!target) {
          inputBuffer = inputType === 'file' ? await file!.arrayBuffer() : (encoder.encode(textSecret).buffer as ArrayBuffer);
        }
        // Stop, a tab switch or the lock can land while a large file is still
        // being read. Every await from here to the worker is a point where the
        // operation may already be disowned, and going on would start a fresh
        // worker and a full derivation whose result is then thrown away (and,
        // after a Stop had terminated the worker, announce that the browser
        // could not start one).
        if (isStale()) return;
        // §4.7. The authenticator has to be asked *here*, on the main thread,
        // before any work is handed over: a Worker cannot reach
        // navigator.credentials. The slot salt is chosen first because the PRF
        // salt derives from it, so the question put to the key depends on a
        // value the container does not yet contain.
        let passkey: { prfOutput: Uint8Array; salt: Uint8Array } | undefined;
        // §4.8 rules a passkey out: it would open the backup on its own.
        if (enrolsPasskey(policy)) {
          const { derivePrfSalt } = await loadKeym2();
          const { enrolPasskey } = await import("@/lib/webauthn-prf");
          const slotSalt = crypto.getRandomValues(new Uint8Array(32));
          prfOutput = await enrolPasskey(await derivePrfSalt(slotSalt));
          passkey = { prfOutput, salt: slotSalt };
        }

        if (isStale()) return;

        // What the receipt says about protection comes from the same
        // functions the inspector's plan pane uses; the parsed pane says it
        // again from the bytes, and receipt.spec.ts holds the two together.
        const sealedWith: CreationSettings = {
          inputType: inputType === 'file' ? 'file' : 'text',
          kdf: kdfLabelOf(kdfChoice, argonMemoryMiB, argonTimeCost, argonParallelism),
          cipher: cipherLabelOf(cipherChoice),
          padded: hideSize,
          waysIn: policy.waysIn,
        };
        const receiptOf = (from: string, to: string, onScreen: boolean, bytes: number): Receipt => ({
          from,
          to,
          kdf: kdfLabelOf(kdfChoice, argonMemoryMiB, argonTimeCost, argonParallelism),
          cipher: cipherLabelOf(cipherChoice),
          waysIn: policy.waysIn.map(describeWayIn),
          bytes,
          onScreen,
          shares: shamirEnabled ? { threshold: shamirThreshold, count: shamirCount } : null,
        });

        if (target) {
          // A file above the in-memory cap, streamed to the file the user
          // chose. The worker reads the file a chunk at a time and hands each
          // piece of the container here, in order; each is written before the
          // next is acknowledged. Until `commit()` resolves, what is on disk is
          // a temporary file and nothing has been saved.
          const { keym2ContainerLength, keym2SlotCountOffset } = await loadKeym2();
          if (isStale()) return;
          const saveTo = target;
          const plaintextLength = file!.size;
          let written = 0;
          // The container's exact length, from its own head (version, cipher
          // and slot count), so progress counts the chunks written against
          // the chunks there will be.
          let total = 0;
          let shown = -1;
          const streamed = await encryptFileViaWorker(
            file!,
            mutablePassword,
            keyFileBuffer,
            { kdf, cipher: cipherChoice, padded: hideSize },
            async (bytes) => {
              if (total === 0) {
                try {
                  const version = bytes[4] as number;
                  total = keym2ContainerLength(
                    version,
                    bytes[5] as CipherId,
                    bytes[keym2SlotCountOffset(version)] as number,
                    plaintextLength
                  );
                } catch {
                  total = -1;
                }
              }
              await saveTo.write(bytes);
              written += bytes.byteLength;
              if (total > 0 && !isStale()) {
                const now = Math.min(99, Math.floor((written / total) * 100));
                if (now !== shown) {
                  shown = now;
                  setSaveProgress(now / 100);
                }
              }
            },
            shamirRequestOf(policy),
            passkey,
            onWriteStage
          );
          // Transferred to the worker; nothing of it is left here.
          keyFileBuffer = null;

          // The commit point. Checked immediately before it: an operation the
          // user has moved on from discards its file in the `finally`. From
          // here until the close resolves, Stop and mode or input switches are
          // held off, because the file is about to exist and the shares it was
          // written with must reach the page with it.
          if (isStale()) return;
          committingRef.current = true;
          setFileActivity("assembling");
          setSaveCommitting(true);
          await saveTo.commit();
          committingRef.current = false;
          // Only a wipe can have moved the operation on during the commit.
          // The file is saved; the page was asked to forget everything.
          if (isStale()) return;

          // Saved. Only now does the page describe a backup, and only now are
          // the shares shown: they must never appear for a file that was not
          // committed, because they would open nothing anyone has.
          setSealedPeek(streamed.head.slice(0, Math.min(KEYM2_HEADER_PEEK_BYTES, streamed.head.byteLength)));
          setRehearsal({ kind: "idle" });
          setRehearsalOpen(false);
          setRehearsalInput("");
          setRehearsalPassword("");
          setCreated({ armored: "", digest: streamed.digest, inputType: "file" });
          setReceipt(receiptOf(file!.name, saveTo.name, false, streamed.bytes));
          dispatchWorkflow({ type: "sealed", job: opId, settings: sealedWith });
          dispatchWorkflow({ type: "export-started", how: "save", at: new Date().toISOString() });
          setFile(null);
          if (streamed.shares) {
            setIssuedShares({
              threshold: shamirThreshold,
              shares: streamed.shares,
              withPassword: !policy.sharesOpenAlone,
            });
          }
          finishOperation(null, null);
          return;
        }

        // §4.6. Requested in the same call that writes the container, so the
        // share secret is generated and dropped inside the worker and the
        // password is not held past the operation that already needed it.
        const encrypted = await encryptViaWorker(
          inputBuffer!,
          mutablePassword,
          keyFileBuffer,
          { kdf, cipher: cipherChoice, padded: hideSize },
          shamirRequestOf(policy),
          passkey,
          onWriteStage
        );
        resultBuffer = encrypted.data;
        if (!isStale() && guided) setFileActivity("assembling");
        // The inspector's copy of what was just written: header and slot
        // table only, sliced synchronously — the note below forbids an await
        // in this window, and this needs none.
        if (!isStale()) {
          setSealedPeek(
            new Uint8Array(resultBuffer.slice(0, Math.min(KEYM2_HEADER_PEEK_BYTES, resultBuffer.byteLength)))
          );
        }
        if (!isStale()) {
          // A rehearsal describes the container it was run against. Only a
          // wipe used to clear it, so after rehearsing one backup and sealing
          // another, the new dialog showed the old result and the new paper
          // vault was stamped as rehearsed when it never had been.
          setRehearsal({ kind: "idle" });
          setRehearsalOpen(false);
          setRehearsalInput("");
          setRehearsalPassword("");
        }
        if (encrypted.shares && !isStale()) {
          // Straight to the modal. These exist exactly once — nothing can
          // reissue them — so they must not be left to be noticed.
          setIssuedShares({
            threshold: shamirThreshold,
            shares: encrypted.shares,
            withPassword: !policy.sharesOpenAlone,
          });
        }
        // **Do not put an `await` between here and the delivery below.**
        //
        // The auto-lock fires from a timer, so it can only interleave at a task
        // boundary. Today there is none between issuing the shares and writing
        // the container out, which is the only reason the bad interleaving is
        // unreachable: shares displayed, then the lock, then the container
        // silently not delivered — a set of one-time shares for a backup the
        // user never received, presented as if it were their recovery kit.
        //
        // A lock that fires during `encryptViaWorker` above is fine and is the
        // common case: `isStale()` is then true here, the shares are dropped
        // *and* so is the container, and the user redoes an operation that
        // produced nothing. Nothing is left half-issued.
        //
        // Anything added below that needs to await must re-check `isStale()`
        // after the await and before touching state, the way the text branch
        // does.

        // Section 06e. Taken before the bytes leave: a verify later compares
        // its input with this to tell whether it opened this exact backup.
        const digest = await sha256Hex(new Uint8Array(resultBuffer));
        if (isStale()) return;

        if (inputType === 'file') {
            const blob = new Blob([resultBuffer]);
            if (isStale()) return;
            triggerDownload(blob, outName);
            setCreated({ armored: "", digest, inputType: "file" });
            setReceipt(receiptOf(file!.name, outName, false, resultBuffer.byteLength));
            dispatchWorkflow({ type: "sealed", job: opId, settings: sealedWith });
            setFile(null);
        } else {
            if (isStale()) return;
            // §7's armor: base64url, unpadded, so the blob survives being
            // pasted into a URL, a filename or a QR code without escaping —
            // and so nobody has to strip `=` by hand from a backup they are
            // trying to recover. Dynamically imported for the same reason the
            // crypto core imports it that way.
            const { armorKeym2 } = await loadKeym2();
            // The staleness check above ran before this await. The module is
            // usually cached, so the gap is a microtask, but "usually" is not
            // the rule the rest of this function keeps.
            if (isStale()) return;
            const armored = armorKeym2(new Uint8Array(resultBuffer));
            setOutputText(armored);
            setCreated({ armored, digest, inputType: "text" });
            setReceipt(receiptOf("text", "keym2: container, on screen", true, resultBuffer.byteLength));
            dispatchWorkflow({ type: "sealed", job: opId, settings: sealedWith });
            setTextSecret('');
            // A notice that says the text is unchanged is not true of an empty box.
            setTextInputRejected(null);
            // The grid's cells hold the same plaintext; sealed means gone.
            setCompactSeed(false);
            setSeedWords((w) => w.map(() => ""));
            setSeedChecksum(null);
            setSeedConfirmedPhrase(null);
            setPreSeedText(null);
        }

      } else { // Decrypt — the KEYM container is self-describing, and legacy
        // IttyBitz (IBTZ) blobs are auto-detected and handled transparently.
        //
        // A backup above the in-memory cap is never read whole on this
        // thread: the worker reads it a chunk at a time, and the page reads
        // its head, which is all the notice, the passkey salt and the shares
        // check below need. It reaches here to be verified in any browser
        // with a worker, or to be opened and saved where the user chooses in
        // one that also has the save dialog; the limits above refused the
        // rest.
        const streamOpen = inputType === 'file' && file!.size > MAX_CONTAINER_SIZE;
        // Only a raw file can be compared directly with the binary spares.
        // Text, paper and HTML readers authenticate the container inside it.
        let decodedFile = false;
        const streamVerify = streamOpen && verifying;
        const streamDecrypt = streamOpen && !verifying;
        let streamHead: Uint8Array | null = null;
        if (streamOpen) {
            streamHead = new Uint8Array(await file!.slice(0, KEYM2_HEADER_PEEK_BYTES).arrayBuffer());
            if (isStale()) return;
            const { isKeym2Binary } = await loadKeym2();
            if (!isKeym2Binary(streamHead)) {
              // Only a binary KEYM v2, v3 or v4 container can be read a chunk
              // at a time. KEYM v1 and IttyBitz are one block by format, and
              // anything this large is not a file this app could open in
              // memory either.
              throw new KeymakerError("too-large", notStreamableRefusal(detectFormat(streamHead), verifying));
            }
        } else if (inputType === 'file') {
            inputBuffer = await file!.arrayBuffer();
            const fromText = await containerFromTextFile(new Uint8Array(inputBuffer));
            // Copied rather than `.buffer`: a reader may hand back a view into
            // a larger buffer, and the container must be exactly its bytes.
            if (fromText) {
              decodedFile = true;
              inputBuffer = new Uint8Array(fromText).buffer as ArrayBuffer;
            }
        } else {
            let blobText = textSecret.trim();

            // Bound the *encoded* length before decoding, whichever encoding it
            // turns out to be. atob() plus the byte-copy allocates roughly 1.75x
            // the string before decryptData() has a buffer it can measure, so
            // the core size check cannot protect this step — only preceding it
            // can. This is checked before the prefix is stripped rather than
            // after, so it cannot be skipped by a paste that has no prefix.
            if (blobText.length > MAX_BASE64_INPUT_CHARS) {
              // Typed, so a size limit is reported as a size limit. As a plain
              // Error this fell through the catch below and told the user their
              // password might be wrong — about a paste they could see was huge.
              throw new KeymakerError("too-large", oversizeRecoveryHelp());
            }

            let bytes: Uint8Array;
            if (blobText.startsWith(KEYM_V2_TEXT_PREFIX)) {
              // Case-sensitive and byte-exact — see the note on the constants.
              // Also base64url rather than base64, so this cannot go through
              // base64ToUint8Array.
              const { dearmorKeym2 } = await loadKeym2();
              bytes = dearmorKeym2(blobText);
            } else {
              if (blobText.toUpperCase().startsWith(KEYM_V1_TEXT_PREFIX)) {
                blobText = blobText.slice(KEYM_V1_TEXT_PREFIX.length);
              }
              bytes = base64ToUint8Array(blobText);
            }
            inputBuffer = bytes.buffer as ArrayBuffer;
        }

        // Copy the header before the call. The buffer is transferred to the
        // worker, which detaches it here — reading it afterwards would yield
        // zero bytes and the format readback below would silently go blank.
        //
        // 1 KiB, not the 128 bytes this used to take. 128 covered the largest
        // KEYM v1 header (71) with room to spare, but a slot table reaches 953
        // bytes at v3 + chained + the eight slots §6 allows. Pricing the unlock
        // below needs all of them, and a peek that stopped short would silently
        // price nothing at all — on exactly the expensive container this is
        // for. The size and its derivation live beside the format constants
        // they depend on; keym2-dispatch.mts asserts the relationship.
        const headerPeek =
          streamHead ??
          new Uint8Array(inputBuffer!.slice(0, Math.min(KEYM2_HEADER_PEEK_BYTES, inputBuffer!.byteLength)));
        // What the passkey and shares checks below read: the container's
        // header and slot table. The whole container in memory, or the head of
        // one read a chunk at a time, which holds both.
        const structural = streamHead ?? new Uint8Array(inputBuffer!);

        // Say so before the wait, not after it.
        //
        // Everything below this line is the unlock: the worker call, the KDF
        // for every slot a password could match, and only then a result. A
        // container can honestly ask for minutes of that, and until now the
        // app gave no sign until it was over. This is the one moment the cost
        // is knowable — it is declared in the header — and not yet spent.
        // No format check: keym2UnlockCost parses a v2 core header and returns
        // null for anything else, so a v1 container or a stray blob is simply
        // priced at nothing. Checking `decryptResult.format` here would be
        // reading a variable the worker has not produced yet — the whole point
        // is that this runs first.
        {
          const { keym2UnlockCost, describeUnlockCost } = await loadKeym2();
          const cost = keym2UnlockCost(headerPeek);
          const notice = describeUnlockCost(cost);
          // Same freeze, arriving from the other direction: here the KDF is the
          // container's choice rather than the user's, so the warning is driven
          // by what the header declares. A container can be cheap by the cost
          // ratio and still freeze the tab, so this is asked independently of
          // `notice` rather than folded into it.
          let freeze: string | null = null;
          if (cost !== null && cost.argon2Slots > 0) {
            const { workerWillBeUsed } = await import("@/lib/crypto-client");
            if (!(await workerWillBeUsed())) {
              freeze =
                "This browser could not start the background worker, so Argon2id will run " +
                "on the page's own thread. The tab will stop responding until it finishes — " +
                "there is no Stop button while that happens. Nothing is wrong and nothing " +
                "is lost; it will come back on its own.";
            }
          }
          const combined = [notice, freeze].filter(Boolean).join(" ");
          if (combined && !isStale()) {
            setUnlockCostNotice(combined);
            // Same reason as the encrypt side: if this one carries the freeze
            // warning, the unlock below is about to take the event loop.
            if (freeze) await paintedFrame();
          }
        }

        // §4.7. A passkey unlock reads before it asks. The PRF salt derives
        // from the slot's own salt, so the container has to be parsed, the
        // passkey slot found and its salt turned into a question before the
        // authenticator has anything to answer — the reverse of every other
        // unlock, where the secret comes first.
        //
        // The *first* passkey slot is used, not all of them. Nothing in the
        // container says which key belongs to which slot (§4.7 stores no
        // identifier), so trying several would mean one authenticator tap per
        // slot, most of them wrong, with no way to explain why. One tap against
        // one slot fails the same way a wrong password does, which is at least
        // a failure the user already understands. Containers with more than one
        // enrolled passkey are the case this does not serve; enrol the second
        // key on its own copy until that changes.
        // As on the encrypt side: the file read and the header peek above are
        // awaits, and a disowned operation must not ask for a passkey tap or
        // start a derivation.
        if (isStale()) return;
        if (usePasskey) {
          const { passkeySlotSaltsKeym2, derivePrfSalt } = await loadKeym2();
          const { assertPasskeyPrf } = await import("@/lib/webauthn-prf");
          const salts = passkeySlotSaltsKeym2(structural);
          if (salts.length === 0) {
            throw new KeymakerError(
              "invalid-input",
              "This container has no passkey enrolled. Unlock it with its password."
            );
          }
          prfOutput = await assertPasskeyPrf(await derivePrfSalt(salts[0]!));
        }

        // §4.8's MAY, taken: strips for a slot that also takes the password,
        // with no password typed, can never open it. Said before any work, in
        // the one sentence an heir needs, rather than after a derivation as
        // "decryption failed" about strips that were never wrong. From the slot
        // salts, which are in the clear, so it tells nobody anything new.
        if (suppliedShares.length > 0 && !mutablePassword) {
          const { sharesNeedPasswordKeym2 } = await loadKeym2();
          if (await sharesNeedPasswordKeym2(structural, suppliedShares)) {
            throw new KeymakerError(
              "credential-required",
              "These strips open this backup together with its password. Type the password as well, then try again."
            );
          }
        }

        /**
         * The info line: what was opened, and how. Shared by the decrypt and
         * the verify so the two cannot describe the same file differently.
         * It awaits the v2 module, so callers check staleness after it.
         */
        const describeOpened = async (opened: {
          format: DetectedFormat;
          weakKdf: string | null;
          keyFileUsed: boolean;
          slotTable: "authentic" | "changed" | "not_available";
        }): Promise<string> => {
          // Info line + legacy-format nudge.
          //
          // 6.1. These name a *container*, so they carry the format's name and
          // not the application's. "Keymaker v2" became ambiguous the moment the
          // app's own version reached 2.0.0: `Format: Keymaker v2` gives a reader
          // no way to tell whether it describes the file they just opened or the
          // program that opened it — and this line is exactly where someone looks
          // when a file will not open. The legacy labels below already carry
          // their own format's name, which is why they never had the problem.
          const formatLabels: Record<DetectedFormat, string> = {
            "keym-v1": "KEYM v1",
            "keym-v2": "KEYM v2",
            "keym-v3": "KEYM v3",
            "keym-v4": "KEYM v4",
            "ibtz-v1": "IttyBitz v1 (legacy)",
            "ibtz-v0": "IttyBitz v0 (legacy)",
          };
          let info = `Format: ${formatLabels[opened.format]}`;
          // Set when the container was written with derivation parameters weaker
          // than this version would use. It changes nothing about the decryption
          // that just succeeded — the file opened, on the terms it was written —
          // and is appended below purely so the owner knows to consider
          // re-encrypting rather than inheriting the weakness unaware.
          // Taken from the reader, which knows which slot answered. It used to be
          // taken from `inspect…(headerPeek)`, which reads slot 0 — correct for
          // the one-slot containers this app writes, and wrong for every other
          // shape: unlock a two-slot container with the heir's share set and the
          // advisory described the owner's passphrase slot. Worse, an attacker
          // who can reorder a table chooses which slot is at index 0, and so
          // chooses which KDF the owner is told about.
          //
          // The labels beside it still come from the header. Those describe the
          // *container* — its cipher, its slot count — which is a property of the
          // file rather than of the way in, and slot 0's KDF label is the
          // conventional summary of it.
          if (opened.format === "keym-v1") {
            const inspected = inspectKeym(headerPeek);
            if (inspected) info += ` · ${inspected.kdfLabel} · ${inspected.cipherLabel}`;
          } else if (
            opened.format === "keym-v2" ||
            opened.format === "keym-v3" ||
            opened.format === "keym-v4"
          ) {
            // One inspector for both: every field it reads sits at a
            // version-dependent offset it already resolves from the header.
            const { inspectKeym2 } = await loadKeym2();
            const inspected = inspectKeym2(headerPeek);
            if (inspected) {
              info += ` · ${inspected.kdfLabel} · ${inspected.cipherLabel}`;
              // Only worth saying when it is not the one-slot case every
              // container this version writes has.
              //
              // Read from the header, and `slot_count` is the one header byte no
              // AEAD covers (§5.3). Slot 0's KDF label is authenticated only if
              // slot 0 is what opened it. Both are covered when a v3 slot table
              // authenticates; otherwise, with more than one slot, the line says
              // where they came from rather than presenting them as checked.
              if (inspected.slots > 1) {
                info += ` · ${inspected.slots} slots`;
                if (opened.slotTable !== "authentic") info += " (read from the file, not authenticated)";
              }
            }
          }
          if (opened.weakKdf) {
            info +=
              ` — Heads up: this backup was made with ${opened.weakKdf}. It opened fine and ` +
              `its contents are intact. Re-encrypting it here would store the same ` +
              `secret behind today's stronger settings.`;
          }
          if (opened.keyFileUsed) info += " · key file";
          return info;
        };

        if (isStale()) return;

        if (guided && !verifying) setFileActivity("decrypting");
        if (streamDecrypt) {
          // Phase 1 of a streamed decrypt (format §5.5). The worker derives
          // the key, opens the slot and chunk 0, and keeps the backup open;
          // nothing else is checked yet and no plaintext crosses. No file is
          // asked for here, so a wrong password never creates one, and the
          // save dialog gets the fresh click it needs in phase 2.
          const opened = await openFileViaWorker(
            file!,
            mutablePassword,
            keyFileBuffer,
            suppliedShares.length > 0 ? suppliedShares : undefined,
            prfOutput ?? undefined
          );
          // Transferred to the worker; nothing of it is left here.
          keyFileBuffer = null;
          // The info line without the weak-KDF advisory, which says the
          // contents are intact: they are not checked until phase 2 ends. The
          // full line replaces it once the file is saved.
          const firstInfo = await describeOpened({ ...opened, weakKdf: null });
          const fullInfo = await describeOpened(opened);
          if (isStale()) {
            // Usually a no-op: whatever made this stale terminated the
            // worker or posted to it, and either ended the session.
            discardOpenedFile();
            return;
          }
          setDecryptInfo(firstInfo);
          setPending({
            file: file!,
            name: decryptedFileName(file!.name),
            bytes: opened.bytes,
            openedBy: opened.openedBy,
            info: fullInfo,
            slotTable: opened.slotTable,
            format: opened.format,
            usedShares: suppliedShares.length > 0,
          });
          // Not `finishOperation`: this is not a success yet. The password and
          // any shares stay until the file is saved, so a save that fails on
          // the disk can be tried again; the lock and Wipe still take them.
          return;
        }

        if (verifying) {
          // Roadmap 9.2. The worker answers with a count, not the contents:
          // there is no plaintext on this thread to render, encode, download
          // or scan, so none of the non-verifying path below can run on it.
          // Reaching the next line *is* the result — the worker throws unless
          // the AEAD tag verifies, so the container is intact and the
          // credentials are right. The byte count is reported because "it
          // opens, and it is the size you expect" catches the right password
          // on the wrong backup, which a bare tick does not.
          // Section 06e. Hashed before the worker takes the buffer. A match is a
          // verify of this page's own backup, which the steps count as a
          // recovery test, and as a saved-copy check for a binary file.
          //
          // A backup above the in-memory cap is hashed by the worker as it
          // reads it, over exactly the bytes the reader read, and only when
          // there is a created backup to compare with.
          const createdDigest = createdRef.current?.digest ?? null;
          let inputDigest: string | null;
          let verified: Awaited<ReturnType<typeof verifyViaWorker>>;
          if (streamVerify) {
            setFileActivity("verifying");
            const streamed = await verifyFileViaWorker(
              file!,
              mutablePassword,
              keyFileBuffer,
              suppliedShares.length > 0 ? suppliedShares : undefined,
              prfOutput ?? undefined,
              { digest: createdDigest !== null }
            );
            inputDigest = streamed.digest;
            verified = streamed;
          } else {
            inputDigest = createdDigest ? await sha256Hex(new Uint8Array(inputBuffer!)) : null;
            if (isStale()) return;
            if (guided) setFileActivity("verifying");
            verified = await verifyViaWorker(
              inputBuffer!,
              mutablePassword,
              keyFileBuffer,
              suppliedShares.length > 0 ? suppliedShares : undefined,
              prfOutput ?? undefined
            );
          }
          const info = await describeOpened(verified);
          if (isStale()) return;
          setDecryptInfo(info);
          setSlotTableWarning(verified.slotTable === "changed");
          // Nothing was kept that could be carried over.
          setResealOffer(null);
          const copyMatch = createdDigest === null || inputDigest === null ? "unknown"
            : inputDigest !== createdDigest ? "different"
            : decodedFile ? "embedded" : "same";
          setVerifyResult({
            copyMatch,
            detail: info,
            bytes: verified.bytes,
            method: verified.openedBy,
            inWorker: verified.inWorker,
            checked: checkedInput,
          });
          if (copyMatch === "same" || copyMatch === "embedded") {
            dispatchWorkflow({
              type: "verified",
              check: { how: verified.openedBy, fromFile: inputType === 'file' && copyMatch === "same", at: new Date().toISOString() },
            });
          }
          // The guided receipt announces the actual verdict, including any
          // mismatch. A second success toast can obscure or contradict it.
          finishOperation(null, guided && inputType === "file" ? null : {
            title: "Verified — the backup opens",
            description: "The contents were checked and discarded without being shown.",
          });
          return;
        }

        // Never a streamed input: a backup above the in-memory cap is refused
        // before this unless it is being verified or opened in two phases,
        // both of which returned above.
        const decryptResult = await decryptViaWorker(
          inputBuffer!,
          mutablePassword,
          keyFileBuffer,
          suppliedShares.length > 0 ? suppliedShares : undefined,
          prfOutput ?? undefined
        );
        resultBuffer = decryptResult.data;

        // A decrypt that goes stale mid-flight — a tab or mode switch, or the
        // auto-lock firing during one of the post-result awaits below
        // (inspectKeym2, loadBip39) — must not abandon the recovered plaintext
        // un-zeroed. finishOperation erases it on every success exit, but the
        // early returns that follow skip it, so they zero it here first. The
        // buffer is ours, and zeroing it a second time on a later path is
        // harmless.
        const abandonIfStale = (): boolean => {
          if (!isStale()) return false;
          new Uint8Array(resultBuffer).fill(0);
          return true;
        };

        const info = await describeOpened({
          format: decryptResult.format,
          weakKdf: decryptResult.weakKdf,
          keyFileUsed: decryptResult.keyFileUsed,
          slotTable:
            decryptResult.slotTableAuthentic === null
              ? "not_available"
              : decryptResult.slotTableAuthentic
                ? "authentic"
                : "changed",
        });
        if (abandonIfStale()) return;
        setDecryptInfo(info);
        // v3 §5.2. `false` only ever arrives after a slot has already opened
        // and the payload has already authenticated, so this reports on the
        // container's *recovery options*, never on the data. It deliberately
        // does not say which slot changed: the MAC covers the table as a whole
        // and the sealed table is not recoverable from the tampered one, so
        // "something changed" is the whole of what is known.
        setSlotTableWarning(decryptResult.slotTableAuthentic === false);
        // v3 §6 and §7: a v2 container is still strippable and there is no
        // in-place upgrade, so this is the moment to say so — with the backup
        // open, to the person holding its secret. v1 and IttyBitz files have
        // the same gap and more.
        setResealOffer(
          decryptResult.format === "keym-v3" || decryptResult.format === "keym-v4"
            ? null
            : decryptResult.format
        );
        // Deliberately not a toast of its own. TOAST_LIMIT is 1, so the
        // unconditional "Success!" below replaced this one the instant it
        // appeared and nobody ever read the re-encryption nudge. One toast,
        // both facts.
        // Names the IttyBitz formats rather than "anything that is not v1",
        // because the toast this drives says "This was a legacy IttyBitz file".
        // The old condition was correct only while v1 was the sole KEYM version
        // in existence; the moment v2 containers appear it starts telling
        // people their brand-new file came from IttyBitz.
        legacyNotice = decryptResult.format === "ibtz-v1" || decryptResult.format === "ibtz-v0";

        if (inputType === 'file') {
            const blob = new Blob([resultBuffer]);
            triggerDownload(blob, decryptedFileName(file!.name));
            setRestoredSource(peekSourceId);
        } else {
            // KM-R08. Fatal, because the default replaces every malformed byte
            // with U+FFFD and reports success. A container written by another
            // conforming implementation may hold arbitrary bytes; decoding
            // those leniently hands the user irreversibly mangled data under a
            // green tick, which is the worst failure this app can produce —
            // the plaintext authenticated, and then we broke it.
            let decryptedText: string;
            try {
              decryptedText = new TextDecoder("utf-8", { fatal: true }).decode(resultBuffer);
            } catch {
              // The bytes are verified and in hand. Making the user derive the
              // key a second time in File mode to get at them would be a
              // pointless second Argon2id run, so hand them over now and say
              // plainly what happened.
              if (abandonIfStale()) return;
              triggerDownload(new Blob([resultBuffer]), "decrypted.bin");
              finishOperation(resultBuffer, {
                title: "Decrypted, but not text",
                description:
                  "This container holds bytes that are not valid UTF-8, so there is nothing to show. " +
                  "It decrypted and authenticated correctly — the contents have been downloaded as decrypted.bin.",
              });
              return;
            }
            setOutputText(decryptedText);
            setRestoredSource(peekSourceId);

            // Detect whether the decrypted text is a valid BIP-39 mnemonic —
            // this only labels the QR button and picks the SeedQR encoding.
            // Best-effort: if the lazy module can't load (e.g. offline before
            // the chunk was cached), treat the output as plain text rather
            // than failing the decryption.
            try {
              const { validateBip39 } = await loadBip39();
              const result = await validateBip39(decryptedText);
              if (abandonIfStale()) return;
              setDecryptedQrStatus(
                result.valid
                  ? { kind: "seed", words: result.words }
                  : { kind: "plain", seedShaped: result.seedShaped }
              );
            } catch {
              if (abandonIfStale()) return;
              setDecryptedQrStatus({ kind: "plain", seedShaped: false });
            }
        }
      }

      // The ordinary success path. Everything it used to do inline — erase the
      // buffer, announce, drop the shares, drop the password — now lives in
      // `finishOperation`, which the verify-only and non-text paths call too.
      // That is the point: three exits, one definition of "cleaned up".
      const done = `Your ${inputType} has been successfully ${mode === 'encrypt' ? 'encrypted' : 'decrypted'}.`;
      finishOperation(
        resultBuffer,
        // The guided file result stays on screen. Keep legacy warnings.
        mode === 'encrypt' || (guided && inputType === "file" && !legacyNotice)
          ? null
          : {
              title: legacyNotice ? "Decrypted — legacy container" : "Success!",
              description: legacyNotice
                ? `${done} This was a legacy IttyBitz file; consider re-encrypting it in Keymaker format.`
                : done,
            }
      );
    } catch (error: unknown) {
        // Which failures may be shown verbatim is decided by the crypto core's
        // error *type*, not by matching its message text here.
        //
        // The previous exact-match array could never match an interpolated
        // message, so "KDF parameter out of range: PBKDF2 iterations is
        // 10000001, expected 1..10000000" — a tampered container — fell through
        // to "the password may be incorrect". Same for an oversized paste. The
        // app told people their password was wrong when their file was broken.
        //
        // KeymakerError is only ever raised for structural or configuration
        // faults, which describe the file or the call rather than the secret.
        // A genuine authentication failure is a plain Error and still collapses
        // to one generic string, so wrong-password and corrupt-ciphertext stay
        // indistinguishable.
        // A save that did not complete says so in its own words: what was not
        // saved, and what may be left where the user chose to save.
        const safeMessage = error instanceof SaveFailed || isUserFacingError(error)
          ? error.message
          : guided && mode === 'decrypt' && verifyOnly && inputType === 'file'
            ? 'The unlock details may be incorrect, or the file may be damaged.'
            : mode === 'decrypt'
              ? 'Decryption failed. The password or key file may be incorrect, or the data may be corrupted.'
              : 'Processing failed. Please try again.';

        if (!isStale()) {
          // Inline and announced (role="alert" beside the button), in place of
          // a toast that disappeared and was announced a second time.
          setProcessError({ mode, message: safeMessage });
        }
    } finally {
      // Whatever the worker never took, on every exit: a stale return, a
      // dismissed passkey prompt, a paste that failed to decode, a thrown
      // size limit. Transferred buffers are detached and the erase is a no-op
      // on them; the rest is plaintext or key material that was about to sit
      // in the heap until GC. A stale operation may not touch the UI below,
      // but these buffers are its own, and erasing them is the one thing it
      // still owes.
      secureErase(inputBuffer);
      secureErase(keyFileBuffer);
      secureErase(prfOutput);
      // A streamed encrypt's file is this operation's, stale or not: if it
      // was not committed (a failure, a Stop, a switch, a refusal), discard
      // what was written. Never `handle.remove()`: if the user chose to
      // overwrite a file, that could delete it. Awaited before the spinner
      // comes down, so a new run cannot start while this one still holds it.
      if (target) {
        committingRef.current = false;
        if (target.state !== "committed") await target.abort();
        if (streamingSaveRef.current === opId) {
          streamingSaveRef.current = null;
          setSaveCommitting(false);
          setSaveProgress(null);
        }
      }
      // Only the operation that still owns the UI may touch it — a stale one
      // writing here is the data-loss half of B1. The password clear moved to
      // the success path (U13); the spinner has to come down on every outcome,
      // so it stays.
      if (!isStale()) {
        setIsLoading(false);
      }
      // Ends this job's wait if nothing sealed it: a failure, a Stop, or a
      // switch. The reducer ignores it when the job did seal, and when a newer
      // job is being waited on, so this never ends anyone else's.
      if (mode === 'encrypt') dispatchWorkflow({ type: "job-ended", job: opId });
    }
    // §4.6 additions: useShares, shareInput, shamirEnabled, shamirThreshold and
    // shamirCount. Omitting them left processData closing over the values from
    // the render before the user touched any of them, so the share path took
    // the no-credential exit while every control leading to it looked live —
    // a click that did nothing at all, with no error to explain it.
  }, [keyCheckRequired, peekSourceId, shareError, seedIncomplete, checkingSavedFile, guided, file, mode, keyFile, useKeyFile, toast, inputType, textSecret, password, generated, kdfChoice, argonTimeCost, argonMemoryMiB, argonParallelism, cipherChoice, obscureFilename, isLoading, verifyOnly, useShares, shareInput, shamirEnabled, hideSize, shamirThreshold, shamirCount, sharesNeedPassword, passkeyEnabled, usePasskey, policy, setPending]);
  // After the commit in which `processData` changed: a press waiting on the
  // worker reads this to learn that what it was acting on has changed.
  useEffect(() => {
    formVersionRef.current++;
  }, [processData]);
  useEffect(() => {
    workspacePageRef.current = workspacePage;
  }, [workspacePage]);

  /**
   * Phase 2 of a streamed decrypt: "Save decrypted file…".
   *
   * The save dialog is the first thing awaited, for the click's activation.
   * Cancelling it changes nothing: the backup stays open in the worker and the
   * control stays, so the owner can choose again. Once a file is chosen the
   * worker drains the backup to it a chunk at a time, and each chunk is
   * erased here as soon as it is written.
   *
   * §5.5, the reason for all of it: the file is committed (closed, which is
   * what saves it) only after the worker's final drain answer, which it sends
   * only after the last chunk opened under `final_flag`, the payload was
   * consumed exactly and, for v4, the padding was zero. Any failure, a Stop,
   * the lock, a switch or a newer operation discards the file instead, and
   * never removes it (see `save-target.ts`). Only after the commit does the
   * page say "decrypted".
   */
  const savePendingFile = useCallback(async () => {
    const pending = pendingSaveRef.current;
    if (!pending || isLoadingRef.current || committingRef.current) return;
    // Anything posted to the worker since phase 1 (a rehearsal on the
    // Recovery page, say) ended its session. Said before the dialog, so no
    // file is created for a save that cannot happen.
    if (!openedFileHeld()) {
      setPending(null);
      toast({ title: "Nothing was saved", description: OPENED_BACKUP_CLOSED });
      return;
    }
    const opId = ++opSeqRef.current;
    const isStale = () => opSeqRef.current !== opId;

    let target: SaveTarget | null;
    try {
      target = await chooseSaveTarget(pending.name, "decrypt");
    } catch (error) {
      if (!isStale()) {
        toast({
          title: "Nothing was saved",
          description: error instanceof SaveFailed ? error.message : DECRYPT_SAVE_PICKER_FAILED,
          variant: "destructive",
        });
      }
      return;
    }
    if (!target) {
      if (!isStale()) {
        toast({
          title: "Nothing was saved",
          description: "No file was chosen, so nothing was saved. The backup is still open, so you can choose where to save it again.",
        });
      }
      return;
    }
    if (isStale() || pendingSaveRef.current !== pending) {
      // The lock, a switch or a newer operation landed while the dialog was
      // open. The writable is this click's, stale or not.
      await target.abort();
      return;
    }

    const saveTo = target;
    // The worker's session is single use: from here it is drained or gone.
    setPending(null);
    streamingSaveRef.current = opId;
    streamingKindRef.current = "decrypt";
    setFileActivity("decrypting");
    setSaveProgress(0);
    setIsLoading(true);
    let written = 0;
    let shown = -1;
    try {
      await drainOpenedFileViaWorker(async (bytes) => {
        try {
          await saveTo.write(bytes);
        } finally {
          // Plaintext. Written, or refused; either way this page is done with it.
          bytes.fill(0);
        }
        written += bytes.byteLength;
        if (pending.bytes > 0 && !isStale()) {
          const now = Math.min(99, Math.floor((written / pending.bytes) * 100));
          if (now !== shown) {
            shown = now;
            setSaveProgress(now / 100);
          }
        }
      });

      // The commit point: the worker has said every chunk verified to the end.
      // Checked immediately before it, and held off against Stop and switches
      // for the moment it takes, as the streamed encrypt does.
      if (isStale()) return;
      committingRef.current = true;
      setSaveCommitting(true);
      await saveTo.commit();
      committingRef.current = false;
      if (isStale()) return;

      // Saved. Only now is anything described as decrypted, and only now are
      // the advisory and the slot-table warning shown, both of which say the
      // contents are intact.
      setDecryptInfo(pending.info);
      setSlotTableWarning(pending.slotTable === "changed");
      setResealOffer(pending.format === "keym-v3" || pending.format === "keym-v4" ? null : pending.format);
      setSavedDecrypt({ name: saveTo.name, bytes: written });
      setRestoredSource(peekSourceId);
      toast({
        title: "Decrypted and saved",
        description: `Every part of the backup checked out, and it was saved as ${saveTo.name}.`,
      });
      // U13, as `finishOperation` does on success.
      if (pending.usedShares) setShareInput('');
      setPassword('');
    } catch (error) {
      // Generic about why (format §6), except when the file itself refused a
      // write or the close, which is about the disk and not the backup.
      if (!isStale()) {
        toast({
          title: "Nothing was saved",
          description: error instanceof SaveFailed ? error.message : DECRYPT_SAVE_FAILED,
          variant: "destructive",
        });
      }
    } finally {
      committingRef.current = false;
      if (saveTo.state !== "committed") await saveTo.abort();
      if (streamingSaveRef.current === opId) {
        streamingSaveRef.current = null;
        setSaveCommitting(false);
        setSaveProgress(null);
      }
      if (!isStale()) setIsLoading(false);
    }
  }, [toast, setPending, peekSourceId]);

  /** "Discard": end phase 1 without saving. The worker drops the backup and erases what it held. */
  const discardPendingSave = useCallback(() => {
    if (!pendingSaveRef.current) return;
    setPending(null);
    setDecryptInfo(null);
    discardOpenedFile();
    toast({ title: "Nothing was saved", description: "The opened backup was closed, and nothing was saved." });
  }, [toast, setPending]);

  const handleUseKeyFileChange = useCallback((checked: boolean) => {
      setUseKeyFile(checked);
      if (!checked) {
          setKeyFile(null);
      }
  }, []);

  // Encrypt only, and from the same verdict the button uses. On Decrypt the
  // policy does not apply: the right password is whatever the container was
  // sealed with, so a valid legacy password was painted red as if it were
  // wrong. And calling meetsPasswordPolicy without the generated flag
  // disagreed with the button about a generated passphrase.
  const getPasswordStrengthColor = useCallback(() => {
    if (!password || mode !== "encrypt") return "border-input";
    if (passwordMeetsPolicy) return "border-success";
    return "border-destructive";
  }, [password, mode, passwordMeetsPolicy]);

  /**
   * U15. The button is disabled by policy and says nothing about why.
   *
   * The requirements are in the InfoTip beside the Password label, and the
   * toast that spells them out only fires from `processData` — which a disabled
   * button cannot reach. So the one moment the explanation is needed is the one
   * moment nothing offers it, and the user is left with a dead control.
   *
   * Gated on a non-empty password deliberately: before anything is typed the
   * button is disabled for the obvious reason, and saying so would be nagging
   * rather than explaining.
   */
  const blockedByPasswordPolicy = mode === "encrypt" && !!password && !passwordMeetsPolicy;

  /**
   * "Use key file" is on and nothing is chosen. Unlike the password rule this
   * is not gated on typing: the switch is a deliberate act, the file picker
   * sits in a collapsed panel, and the button is the one place that is always
   * in view when it goes dark.
   */
  const blockedByMissingKeyFile = mode === "encrypt" && useKeyFile && keyFile === null;

  // The checksum needs SHA-256, which is async. The answer is stored with the
  // phrase it was computed for and `seedSealState` reads it only for that
  // phrase, so the button is never live on a verdict about other words.
  // The phrase as last rendered. A wipe from a timer (the idle lock) renders
  // before this effect's cleanup runs, so `live` alone could let a digest that
  // lands in that gap write the wiped phrase back into state.
  const seedPhraseRef = useRef(seedPhrase);
  seedPhraseRef.current = seedPhrase;
  useEffect(() => {
    if (!seedPhrase || !bip39) {
      // Nothing to check: drop the last verdict, and the phrase it holds.
      setSeedChecksum(null);
      return;
    }
    let live = true;
    bip39
      .validateBip39(seedPhrase)
      .then((r) => {
        if (live && seedPhraseRef.current === seedPhrase) {
          setSeedChecksum({ phrase: seedPhrase, valid: r.valid });
        }
      })
      .catch(() => {
        // Left as "checking": a verdict this could not reach is not one to
        // invent, and the button stays held.
      });
    return () => {
      live = false;
    };
  }, [seedPhrase, bip39]);
  const confirmSeedPhrase = useCallback(
    (confirmed: boolean) => setSeedConfirmedPhrase(confirmed ? seedPhrase : null),
    [seedPhrase]
  );

  const isProcessButtonDisabled = () => {
    if (isLoading || !isCryptoAvailable) return true;
    const hasInput = inputType === 'file' ? !!file : !!textSecret;
    if (seedIncomplete) return true;
    if (blockedByMissingKeyFile || keyCheckRequired || shareError) return true;
    // §4.6. An heir holds shares and no password, so shares are a credential
    // in their own right — requiring a password here would leave the one flow
    // this feature exists for permanently unreachable.
    const hasCredential =
      !!password ||
      (mode === 'decrypt' && useShares && shareLines.length > 0) ||
      // §4.7. The credential is a tap that has not happened yet, so the button
      // has to be live before it exists — otherwise the only control leading to
      // a passkey unlock is disabled by the absence of the thing it produces.
      (mode === 'decrypt' && usePasskey);
    if (!hasInput || !hasCredential) return true;

    // Review of 10 November, 2.1. A generated password sits in a masked field
    // and is cleared once the backup is sealed, so sealing before it has been
    // shown makes a backup nobody can open. Copy does not count: the
    // clipboard is wiped on a timer.
    if (mode === 'encrypt' && generated && !generatedSeen) return true;

    if (mode === 'encrypt' && !passwordMeetsPolicy) {
        return true;
    }

    return false;
  }

  // px-2.5 until there is room for px-4. The header is a wordmark and three
  // tabs on one row; at the tabs' full padding that row needs 412px, so every
  // phone narrower than an iPhone 14 Pro Max scrolled the whole page sideways —
  // which is what made the results grid look like it was overlapping.
  /**
   * Feed the workbench pane on the decrypt side: the same bounded header peek
   * the unlock-cost notice takes, but read as the input changes rather than
   * when the button is pressed — the whole point of the pane is that the file
   * explains itself before anything is spent. File reads stop at the peek
   * bound; armored pastes decode only a slice sized to cover it, so a
   * pathological paste costs the same as a healthy one (§ the paste gate
   * bounds the full decode separately).
   */
  //
  // Two places clear the peek, and each avoids a no-op re-render its own way.
  //
  // Off the Decrypt tab, it is its own effect keyed on `mode`. Written inside
  // the effect below, which follows `textSecret`, it ran on every keystroke in
  // the Encrypt tab's seed grid and queued a re-render of the whole form each
  // time. (With the guard described next also in place, this split no longer
  // changes what the tests see; it stays because it says what it means.)
  //
  // On the Decrypt tab the effect below has to run on every keystroke, and for
  // text that is not a container it ends by clearing a peek that is already
  // clear. Rather than re-key this effect, the write is made harmless
  // instead: `setDecryptPeek` does nothing when the peek is already null (see
  // `decryptPeekRef`), and still clears it when a container is replaced by
  // text that is not one. Left as it was, the write queued a re-render per
  // keystroke, and a burst of them threw "Maximum update depth exceeded" from
  // inside the handler and dropped characters. Both are covered by
  // tests/browser/seed-burst.spec.ts.
  useEffect(() => {
    if (mode !== "decrypt") setDecryptPeek(null);
  }, [mode]);
  useEffect(() => {
    if (mode !== "decrypt") return;
    let cancelled = false;
    (async () => {
      try {
        if (inputType === "file" && file) {
          const head = await file.slice(0, KEYM2_HEADER_PEEK_BYTES).arrayBuffer();
          if (!cancelled) setDecryptPeek({ bytes: new Uint8Array(head), sourceId: peekSourceId, totalLength: file.size });
          return;
        }
        if (inputType === "text") {
          const trimmed = textSecret.trim();
          if (
            trimmed.startsWith(KEYM_V2_TEXT_PREFIX) &&
            trimmed.length <= MAX_BASE64_INPUT_CHARS
          ) {
            const { dearmorKeym2 } = await loadKeym2();
            // 1392 armor characters cover the peek even if every 64-column
            // line break survived the paste; a slice that cuts mid-quantum
            // throws, is caught, and reads as "nothing loaded yet".
            const head = dearmorKeym2(
              trimmed.slice(0, KEYM_V2_TEXT_PREFIX.length + 1392)
            );
            if (!cancelled) setDecryptPeek({
              bytes: head.subarray(0, KEYM2_HEADER_PEEK_BYTES),
              sourceId: peekSourceId,
              totalLength: trimmed.length <= KEYM_V2_TEXT_PREFIX.length + 1392 ? head.length : null,
            });
            return;
          }
        }
        if (!cancelled) setDecryptPeek(null);
      } catch {
        if (!cancelled) setDecryptPeek(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [mode, inputType, file, textSecret, peekSourceId]);

  /**
   * The encrypt side of the pane restates the form, it does not predict the
   * worker: every string here names the same value processData will hand it.
   * The PBKDF2 literal is the one the operation uses — if that number moves,
   * this label is one of the two places it is written.
   */
  const inspectorPlan: InspectorPlan | null = useMemo(() => {
    if (mode !== "encrypt") return null;
    return {
      kdfLabel: kdfLabelOf(kdfChoice, argonMemoryMiB, argonTimeCost, argonParallelism),
      cipherLabel: cipherLabelOf(cipherChoice),
      cipherId: cipherChoice,
      // From the same policy the worker request is built from, so the plan
      // draws the slots that will be written: one for §4.8, not two, and no
      // passkey slot the worker would refuse. The passkey enrol switch is read
      // there, not `usePasskey`, which is the decrypt-side unlock choice and
      // false on this tab.
      waysIn: policy.waysIn,
      inputBytes:
        inputType === "file"
          ? (file?.size ?? null)
          : textSecret.length > 0
            ? new TextEncoder().encode(textSecret).length
            : null,
    };
  }, [
    mode, kdfChoice, argonMemoryMiB, argonTimeCost, argonParallelism,
    cipherChoice, policy, inputType, file, textSecret,
  ]);

  /** What the next printed sheet says about rehearsal, or nothing yet. */
  const rehearsalStamp =
    rehearsal.kind === "ok" ? { on: rehearsal.on, strips: rehearsal.strips } : undefined;

  /**
   * The receipt's three buttons. Each calls what a control already called:
   * the paper vault's print path, the container's bytes to a download, and —
   * for a seal that issued strips — the heir's own route on the Decrypt tab
   * with the container filled in, verify-only on and the strip box open, so
   * the owner rehearses from the printed sheet exactly as an heir would. The
   * on-screen rehearsal in the shares dialog is the same exercise from the
   * strings; this is the one from paper.
   */
  const printPaperVault = useCallback(async () => {
    if (!savedAccess || !createdArmor.startsWith("keym2:")) return;
    // Section 06: both awaits below are time in which a wipe, a lock or a new
    // job can clear this backup. The print must not go ahead after that.
    const seq = opSeqRef.current;
    const { dearmorKeym2 } = await loadKeym2();
    const container = dearmorKeym2(createdArmor);
    const { parts, tooLarge, setCodes } = await preparePaperParts(container);
    if (opSeqRef.current !== seq) return;
    dispatchWorkflow({ type: "export-started", how: "print", at: new Date().toISOString() });
    setPaperVault({
      waysIn: savedAccess,
      container,
      parts,
      tooLarge,
      setCodes,
      printedOn: new Date().toISOString().slice(0, 10),
      rehearsal: rehearsalStamp,
    });
  }, [createdArmor, rehearsalStamp, savedAccess]);

  const downloadContainer = useCallback(async () => {
    if (!createdArmor.startsWith("keym2:")) return;
    const seq = opSeqRef.current;
    const { dearmorKeym2 } = await loadKeym2();
    if (opSeqRef.current !== seq) return;
    triggerDownload(
      new Blob([dearmorKeym2(createdArmor).slice()]),
      `keymaker-${randomFilenameSuffix()}.keym`
    );
    dispatchWorkflow({ type: "export-started", how: "download", at: new Date().toISOString() });
  }, [createdArmor]);

  /**
   * For work outside this hook that awaits before acting on a backup (the
   * shares dialog's print): take a token first, and act only if it is still
   * current. A wipe, a lock, a switch or a new job moves it.
   */
  const operationToken = useCallback(() => opSeqRef.current, []);
  const isCurrentOperation = useCallback((token: number) => opSeqRef.current === token, []);
  const recordExport = useCallback((how: "download" | "print") => {
    dispatchWorkflow({ type: "export-started", how, at: new Date().toISOString() });
  }, []);

  /**
   * What the form says now, in the terms a backup is sealed with, and what
   * has changed since the one on screen was written. Content is compared
   * separately: after a seal the input is emptied, so anything in it is new.
   */
  const currentSettings = useMemo<CreationSettings>(() => ({
    inputType: inputType === 'file' ? 'file' : 'text',
    kdf: kdfLabelOf(kdfChoice, argonMemoryMiB, argonTimeCost, argonParallelism),
    cipher: cipherLabelOf(cipherChoice),
    padded: hideSize,
    waysIn: policy.waysIn,
  }), [inputType, kdfChoice, argonMemoryMiB, argonTimeCost, argonParallelism, cipherChoice, hideSize, policy]);
  const backupDiffers = useMemo(() => {
    if (workflow.phase !== "created") return null;
    // Section 06g. The input type, the text box and the chosen file are shared
    // with the Decrypt tab. While the form is there, testing this backup, they
    // hold the Decrypt side's input, and reading them as the Encrypt form's
    // reported a change nobody made ("content", "input type"). Going back to
    // Encrypt restores the backup's input type and clears the box, so they are
    // compared only there. The settings (KDF, cipher, size hiding, ways in)
    // belong to the Encrypt form wherever the page is, so they always count.
    const onEncrypt = mode === 'encrypt';
    const changes: string[] = settingsChanges(workflow.sealed, {
      ...currentSettings,
      inputType: onEncrypt ? currentSettings.inputType : workflow.sealed.inputType,
    });
    const newContent = onEncrypt && (inputType === 'file' ? file !== null : textSecret.length > 0);
    if (newContent) changes.unshift("content");
    return changes.length > 0 ? changes : null;
  }, [workflow, currentSettings, mode, inputType, file, textSecret]);
  const exportsStarted = useMemo(() => latestExports(workflow), [workflow]);
  // A controller change can land during entry, long before a job starts.
  // Reuse the lock's inventory (including issued shares) and also protect
  // work that can outlast the draft, including the clipboard clear.
  useUpdateHold(
    hasSecretsToLock || unexportedBackup || calibrating ||
    clipboardDeadline !== null || clipboardClearPending || clipboardWrites > 0
  );
  // S-49. Arm during the operation. A file can enter close() before
  // React renders saveCommitting, and only later deliver one-time shares.
  useLeaveWarning(unexportedBackup || issuedShares !== null || isLoading);

  /**
   * Section 06d. What has changed since the verify on screen checked its
   * input, or null while the form still holds exactly that. A successful
   * check clears the password and any shares it used, so anything in them now
   * was typed for a new attempt.
   */
  const verifyDiffers = useMemo(() => {
    if (!verifyResult) return null;
    const now: VerifiedInput<File> = {
      inputType: inputType === 'file' ? 'file' : 'text',
      file,
      text: inputType === 'file' ? '' : textSecret,
      keyFile,
      useShares,
      usePasskey,
    };
    const typedSince = password !== '' || (useShares && shareInput.trim() !== '');
    const changes = verifyChanges(verifyResult.checked, now, typedSince);
    return changes.length > 0 ? changes : null;
  }, [verifyResult, inputType, file, textSecret, keyFile, useShares, usePasskey, password, shareInput]);
  /**
   * Section 06, part b. The six steps of making a backup, each in the state
   * the page's own evidence supports. Status only: nothing here gates a
   * control. See `workflowSteps` for what counts as done.
   */
  const steps = useMemo(() => workflowSteps({
    workflow,
    hasContent: (inputType === 'file' ? !!file : !!textSecret) && !seedIncomplete,
    credentialReady: !!password && passwordMeetsPolicy && !shareError,
    keyCheckRequired,
    changed: backupDiffers,
    keptOnScreen: receipt ? receipt.onScreen : null,
    exports: exportsStarted,
    printout: printoutCoverage,
    hasShares: !!receipt?.shares,
    rehearsed: rehearsal.kind === "ok",
  }), [workflow, inputType, file, textSecret, seedIncomplete, password, passwordMeetsPolicy, shareError, keyCheckRequired,
    backupDiffers, receipt, exportsStarted, printoutCoverage, rehearsal]);
  const recoveryStep = steps.find((step) => step.id === "recovery");
  const passkeyNotice = verifyResult?.method === "passkey"
    && (verifyResult.copyMatch === "same" || verifyResult.copyMatch === "embedded")
    && recoveryStep?.state !== "done" ? recoveryStep?.detail : undefined;
  const accessRule = useMemo(() => describeAccessRule(policy.waysIn.map(describeWayIn)), [policy]);

  // Guided mode follows the backup: sealing moves on to saving, and a form
  // that no longer holds a backup cannot be on a screen about one.
  const backupExists = workflow.phase === "created";
  // The same test the Content step uses. A shortcut above the form, a wipe or
  // the idle lock can empty the form while a later screen is showing.
  const guideHasContent = (inputType === 'file' ? !!file : !!textSecret) && !seedIncomplete;
  useEffect(() => {
    if (!guided || mode !== "encrypt") return;
    setGuideScreen((screen) => {
      if (backupExists && screen === "review") return "saved-copy";
      if (!backupExists && (screen === "saved-copy" || screen === "recovery")) return "content";
      // Nothing to protect and no backup: the password and review screens
      // have nothing to be about, so the guide starts again. Not while a
      // seal is running, which clears the content just before the backup
      // exists.
      if (!backupExists && !guideHasContent && !isLoading && (screen === "access" || screen === "review")) {
        return "content";
      }
      return screen;
    });
  }, [guided, backupExists, mode, guideHasContent, isLoading]);

  const rehearseFromPaper = useCallback(() => {
    const armored = createdArmor;
    if (!armored.startsWith("keym2:")) return;
    // The mode change resets the form; everything below lands after it.
    handleModeChange("decrypt");
    setInputType("text");
    setTextSecret(armored);
    setUseShares(true);
    setVerifyOnly(true);
  }, [createdArmor, handleModeChange]);

  // The wipe's acknowledgment yields to the next thing on screen.
  useEffect(() => {
    if (hasSecretsOnScreen) setWipeAck(false);
  }, [hasSecretsOnScreen]);

  const handleRehearsalInputChange = useCallback((next: string) => {
    // The same bounds as the decrypt-side share box, for the same reason:
    // this is a share set or it is a paste into the wrong box.
    const rejection = shareInputRejection(next);
    if (rejection) {
      setRehearsalInputRejected(rejection);
      return;
    }
    setRehearsalInputRejected(null);
    setRehearsalInput(next);
    // A new paste is a new attempt; the last verdict no longer describes it.
    setRehearsal((r) => (r.kind === "failed" ? { kind: "idle" } : r));
  }, []);

  /**
   * The rehearsal itself. Identical to the heir's unlock — the worker, the
   * shares and any additional factors — and different from other decrypts in what
   * happens next: nothing. The worker keeps the plaintext and sends back its
   * length, which is the only thing that survives (roadmap 9.2). A result that
   * lands after a wipe or a lock has moved the operation counter is discarded,
   * like any other.
   */
  const rehearsalNeedsKey = savedRule.combined && savedRule.keyFile;
  const runRehearsal = useCallback(async (selected?: File) => {
    if (!issuedShares || !createdArmor.startsWith("keym2:")) return;
    const strips = parseShareLines(rehearsalInput);
    if (strips.length < issuedShares.threshold) return;
    const seq = opSeqRef.current;
    const isStale = () => opSeqRef.current !== seq;
    setRehearsal({ kind: "running" });
    const started = performance.now();
    let rehearsalKey: ArrayBuffer | null = null;
    try {
      if (rehearsalNeedsKey) {
        if (!selected || !selected.size || selected.size > MAX_PLAINTEXT_SIZE) {
          setRehearsal({ kind: "failed", message: "Select the original key file to rehearse this backup." });
          return;
        }
        validateAndSanitizeFile(selected);
        rehearsalKey = await selected.arrayBuffer();
      }
      const { dearmorKeym2 } = await loadKeym2();
      if (isStale()) return;
      // A copy: the worker takes ownership of the buffer it is handed.
      const container = dearmorKeym2(createdArmor).slice();
      // §4.8. Strips that need the password are rehearsed with it, the way an
      // heir would have to open the backup.
      //
      // Roadmap 9.2. A verify, not a decrypt: the worker answers with the
      // length and the plaintext never reaches this thread. It used to arrive
      // whole and be zeroed on the next line, which is a copy of the secret in
      // the page's heap to prove something that does not need it.
      const result = await verifyViaWorker(
        container.buffer as ArrayBuffer,
        issuedShares.withPassword ? rehearsalPassword : "",
        rehearsalKey,
        strips
      );
      if (isStale()) return;
      // A strip pasted twice counts once (§6), so it is listed once.
      const used = [...new Set(strips.map((s) => issuedShares.shares.indexOf(s) + 1))]
        .filter((i) => i > 0)
        .sort((a, b) => a - b);
      setRehearsal({
        kind: "ok",
        on: new Date().toISOString().slice(0, 10),
        strips: used,
        seconds: (performance.now() - started) / 1000,
        bytes: result.bytes,
        inWorker: result.inWorker,
      });
      // The pasted strips have done their job; the ones above are still there.
      setRehearsalInput("");
      setRehearsalPassword("");
    } catch (error) {
      if (isStale()) return;
      setRehearsal({
        kind: "failed",
        // The one failure that is about the device and not the strips is let
        // through as it is; see rehearsalFailureMessage.
        message: rehearsalFailureMessage(
          error,
          issuedShares.threshold,
          issuedShares.shares.length,
          issuedShares.withPassword
        ) + (rehearsalNeedsKey ? " Check that you selected the original key file." : ""),
      });
    } finally {
      secureErase(rehearsalKey);
    }
  }, [issuedShares, createdArmor, rehearsalInput, rehearsalPassword, rehearsalNeedsKey]);

  /**
   * What the command bar offers, and when.
   *
   * Contextual on purpose, the way the page itself is: the generators exist
   * only where a password field does, and the wipe only while there is
   * something to wipe — a command that would do nothing is not listed rather
   * than listed grey. Mode switches go through `handleModeChange`, so they
   * reset state exactly as clicking the tab does; a switch to the mode
   * already showing is filtered out instead of resetting a form for nothing.
   */
  const commandBarCommands = useMemo<CommandBarItem[]>(() => {
    const items: CommandBarItem[] = [];
    if (mode !== "encrypt" || workspacePage !== "workbench") {
      items.push({
        id: "go-encrypt", group: "Go to", label: "Encrypt", icon: Lock,
        keywords: "seal file text mode tab",
        run: () => handleModeChange("encrypt"),
      });
    }
    if (mode !== "decrypt" || workspacePage !== "workbench") {
      items.push({
        id: "go-decrypt", group: "Go to", label: "Decrypt", icon: Unlock,
        keywords: "open unlock container mode tab",
        run: () => handleModeChange("decrypt"),
      });
    }
    if (mode !== "audio" || workspacePage !== "workbench") {
      items.push({
        id: "go-audio", group: "Go to", label: "Audio", icon: FileAudio,
        keywords: "steganography hide sound wav mp3 conceal mode tab",
        run: () => handleModeChange("audio"),
      });
    }
    if (mode !== "tools" || workspacePage !== "workbench") {
      items.push({
        id: "go-tools", group: "Go to", label: "Tools", icon: Dices,
        keywords: "dice entropy mode tab",
        run: () => handleModeChange("tools"),
      });
    }
    // The doors, reachable from the keyboard. After "Go to", so the list
    // still opens on the mode switches command-bar.spec.ts pins; the one
    // already pressed is left out for the same reason the current mode is.
    for (const door of DOORS) {
      if (door.id === currentDoor) continue;
      items.push({
        id: `door-${door.id}`, group: "Start", label: door.title, icon: door.icon,
        keywords: door.keywords,
        run: () => openDoor(door.id),
      });
    }
    // 4.5. In "Start" beside the doors, after them, so the "Go to" order
    // command-bar.spec.ts pins is untouched.
    items.push({
      id: "inheritance", group: "Start", label: "Set up an inheritance",
      icon: ScrollText,
      keywords: "heir estate legacy beneficiary will after death shares recovery",
      run: openInheritance,
    });
    if (mode === "encrypt") {
      items.push({
        id: "generate-password", group: "Encrypt", label: "Generate a random password",
        hint: `${PASSWORD_ENTROPY_BITS} bits`, icon: RefreshCw,
        keywords: "strong csprng",
        run: generatePassword,
      });
      items.push({
        id: "generate-passphrase", group: "Encrypt", label: "Generate a passphrase",
        hint: `${PASSPHRASE_ENTROPY_BITS} bits`, icon: Dices,
        keywords: "diceware words eff wordlist",
        run: generatePassphrase,
      });
      items.push({
        id: "generate-key-file", group: "Encrypt", label: "Generate a key file",
        hint: "64 bytes", icon: KeyRound,
        keywords: "second factor download",
        // Open Advanced first: the key file is selected there, and a
        // download that selects something in a closed panel is a switch
        // flipped out of sight.
        run: () => {
          setIsAdvancedOpen(true);
          generateKeyFile();
        },
      });
      items.push({
        id: "calibrate", group: "Encrypt", label: "Calibrate Argon2id for this device",
        hint: "~1s target", icon: Timer,
        keywords: "kdf memory benchmark measure advanced",
        // Open Advanced first: the calibration note renders there, and a
        // measurement whose result lands somewhere closed is a button that
        // appears to do nothing.
        run: () => {
          setIsAdvancedOpen(true);
          void runCalibration();
        },
      });
    }
    if (hasSecretsOnScreen) {
      items.push({
        id: "wipe-now", group: "Session", label: "Wipe now — clear secrets",
        icon: Trash2,
        keywords: "lock panic clear password",
        run: wipeNow,
      });
    }
    items.push({
      id: "recovery-kit", group: "Reference", label: "Open the recovery kit",
      icon: LifeBuoy,
      keywords: "offline python keym2.py heirs",
      run: () => setIsRecoveryOpen(true),
    });
    items.push({
      id: "verify-build", group: "Reference", label: "Verify this build",
      hint: portable ? "Local file" : "New tab", icon: ShieldCheck,
      keywords: "manifest reproducible signature",
      // Keep the workspace open even if the browser suppresses leave prompts.
      run: portable ? showBuildDetails : () => window.open(`${BASE_PATH}/verify.html`, "_blank", "noopener,noreferrer"),
    });
    items.push({
      id: "github", group: "Reference", label: "Open the source on GitHub",
      icon: Globe,
      keywords: "repository code issues",
      run: () => window.open(KEYMAKER_REPO, "_blank", "noopener,noreferrer"),
    });
    if (workspacePage !== "docs") {
      items.push({
        id: "docs", group: "Reference", label: "Read the docs",
        hint: "in the app", icon: BookOpen,
        keywords: "help guide manual documentation how to mistakes best practices",
        run: () => {
          // Same exit rule as the sidebar: Audio owns secret state.
          if (mode === "audio") handleModeChange("encrypt");
          setSeedDialog(null);
          setWorkspacePage("docs");
        },
      });
    }
    return items;
  }, [
    mode, workspacePage, currentDoor, openDoor, openInheritance, hasSecretsOnScreen, handleModeChange,
    generatePassword, generatePassphrase, generateKeyFile, runCalibration,
    wipeNow,
  ]);

  const activePage = workspacePage === "workbench" ? mode : workspacePage;
  const navigateWorkspace = (next: string) => {
    if (next === "workspace" || next === "recovery" || next === "docs") {
      // Audio owns local secret state. Leaving its view must unmount it.
      if (mode === "audio") handleModeChange("encrypt");
      setSeedDialog(null);
      setWorkspacePage(next);
    } else {
      handleModeChange(next);
    }
  };
  const pageCopy = {
    workspace: ["Secure workspace", "Choose what you want to protect, open, or recover."],
    encrypt: ["Encrypt", "Protect a file, a private note, or a recovery phrase."],
    decrypt: ["Decrypt", "Open an encrypted backup, or verify it without revealing its contents."],
    recovery: ["Recovery", "Prepare another way in. Test it before you need it."],
    audio: ["Audio", "Hide encrypted content inside a WAV file."],
    tools: ["Tools", "Generate entropy from physical dice rolls."],
    docs: ["Docs", "How Keymaker works, how to use it well, and what it does not protect against."],
  } as const;
  const navItems = [
    { id: "workspace", label: "Workspace", icon: FolderOpen },
    { id: "encrypt", label: "Encrypt", icon: Lock },
    { id: "decrypt", label: "Decrypt", icon: Unlock },
    { id: "recovery", label: "Recovery", icon: LifeBuoy },
    { id: "audio", label: "Audio", icon: FileAudio },
    { id: "tools", label: "Tools", icon: Dices },
    { id: "docs", label: "Docs", icon: BookOpen },
  ];
  /**
   * "Check this printout". Each photo is decoded on its own, so one blurred
   * picture is one line saying so rather than a failed batch, and each code is
   * compared with the backup this session wrote: the whole container when it
   * is on screen, otherwise the header and slot table the workbench kept,
   * which is enough for a strip but not for a container symbol.
   */
  const checkPrintout = async (files: readonly File[]) => {
    if (files.length === 0) return;
    setPrintoutBusy(true);
    const seq = opSeqRef.current;
    try {
      const { checkPrintoutCode, describePrintoutFinding, printoutFindingIsProblem } = await import(
        "@/lib/printout-check"
      );
      let container: Uint8Array | null = null;
      if (receipt?.onScreen && createdArmor.startsWith("keym2:")) {
        try {
          const { dearmorKeym2 } = await loadKeym2();
          container = dearmorKeym2(createdArmor);
        } catch {
          container = null;
        }
      }
      const backup = { container, header: receipt ? sealedPeek : null };
      const results: { file: string; text: string; problem: boolean }[] = [];
      const findings: Parameters<typeof mergePrintoutCoverage>[1][number][] = [];
      for (const f of files) {
        try {
          // Every code in the photo, one line each: a whole sheet can be
          // checked in one picture.
          const texts = await decodeAllQrImage(f);
          for (const [i, text] of texts.entries()) {
            const finding = await checkPrintoutCode(text, backup);
            findings.push(finding);
            results.push({
              file: texts.length > 1 ? `${f.name} (${i + 1} of ${texts.length})` : f.name,
              text: describePrintoutFinding(finding),
              problem: printoutFindingIsProblem(finding),
            });
          }
        } catch (e) {
          results.push({
            file: f.name,
            text: e instanceof QrDecodeError ? e.message : "That image could not be read as a QR code.",
            problem: true,
          });
        }
      }
      // A wipe or a new seal while photos were decoding means these lines
      // describe a backup that is no longer the one on the page.
      if (opSeqRef.current !== seq) return;
      setPrintoutFindings(results);
      // Only a check made against the backup on screen can count towards it.
      if (backup.container) setPrintoutCoverage((prev) => mergePrintoutCoverage(prev, findings));
    } finally {
      setPrintoutBusy(false);
    }
  };

  const retryFileCheck = (chooseAnother: boolean) => {
    if (isLoading || !guided || mode !== "decrypt" || !verifyOnly || inputType !== "file") return;
    if (chooseAnother) resetState();
    setProcessError(null);
    setVerifyResult(null);
    setSlotTableWarning(false);
    setDecryptInfo(null);
    // Standalone checks have a separate access screen. Clear the old verdict
    // before review, or it can hide the submit button on the next attempt.
    setGuideScreen(chooseAnother || checkingSavedFile ? "content" : "access");
  };

  // This explicit new task is different from a tab visit, which keeps the
  // receipt and its digest available for further recovery checks.
  const protectAnotherFile = () => {
    if (isLoading || committingRef.current || mode !== "decrypt" || !verifyOnly ||
        verifyResult?.copyMatch !== "same" || verifyDiffers || slotTableWarning ||
        created?.inputType !== "file" || inputType !== "file") return;
    resetState(false);
    setVerifyOnly(false);
    setIsAdvancedOpen(false);
    formModeRef.current = "encrypt";
    setMode("encrypt");
    setGuideScreen("content");
  };

  const returnToBackupTest = (withShares: boolean) => {
    const armored = receipt?.onScreen ? createdArmor : "";
    handleModeChange("decrypt");
    if (armored) {
      setInputType("text");
      setTextSecret(armored);
    }
    // A recovery test must not reuse an earlier passkey choice.
    setUsePasskey(false);
    setUseShares(withShares);
    if (savedRule.keyFile && (!withShares || savedRule.combined)) setUseKeyFile(true);
    setVerifyOnly(true);
  };


  return {
    processError,
    mode, setMode,
    formModeRef,
    workspacePage, setWorkspacePage,
    compactNavigation,
    inputType, setInputType,
    seedMode, setSeedMode,
    seedDialog, setSeedDialog, compactSeed, replacingSeed: seedWords.some(Boolean) || preSeedText !== null,
    seedWords, setSeedWords,
    seedChecksum, seedSeal, confirmSeedPhrase, seedOverflow, setSeedOverflow,
    bip39, setBip39,
    file, setFile,
    qrScanBusy, setQrScanBusy,
    qrInputRef,
    shareQrInputRef,
    textSecret, setTextSecret,
    outputText, setOutputText,
    createdArmor,
    password, setPassword,
    generated, setGenerated,
    showPassword, setShowPassword,
    guided, setGuided, guideScreen, setGuideScreen, generatedSeen, backupExists, protectAnotherFile,
    checkingSavedFile, retryFileCheck,
    showTextSecret, setShowTextSecret,
    isAdvancedOpen, setIsAdvancedOpen,
    formatDetail, setFormatDetail,
    kdfChoice, setKdfChoice,
    argon2Available, setArgon2Available,
    argonTimeCost, setArgonTimeCost,
    argonMemoryMiB, setArgonMemoryMiB,
    argonParallelism, setArgonParallelism,
    deviceFit, setDeviceFit,
    calibrating, setCalibrating,
    calibrationNote, suggestedMemory, finishCalibration, cancelCalibration,
    runCalibration,
    cipherChoice, setCipherChoice,
    obscureFilename, setObscureFilename,
    decryptInfo, setDecryptInfo,
    slotTableWarning, setSlotTableWarning,
    hideSize, setHideSize,
    resealOffer, startReseal, resealNotice,
    showDecryptedText, setShowDecryptedText,
    useKeyFile, setUseKeyFile,
    keyFile, setKeyFile, keyCheck, keyCheckRequired, confirmKeyFile,
    restored: restoredSource === peekSourceId && !!decryptInfo,
    isLoading, setIsLoading, fileActivity: isLoading ? fileActivity : null,
    isLoadingRef,
    unlockCostNotice, setUnlockCostNotice,
    isCryptoAvailable, setIsCryptoAvailable,
    isQrModalOpen, setIsQrModalOpen,
    verifyOnly, setVerifyOnly,
    verifyResult, setVerifyResult,
    isRecoveryOpen, setIsRecoveryOpen,
    inheritanceOpen, setInheritanceOpen,
    accessPolicy: policy,
    isCommandBarOpen, setIsCommandBarOpen,
    isApplePlatform,
    privacyProfile, applyPrivacyProfile, clipboardBusy: clipboardWrites > 0, setDiceDraft, setAudioSession,
    clipboardSecondsLeft,
    clipboardClearPending,
    lockSecondsLeft,
    opSeqRef,
    isDecryptedQrModalOpen, setIsDecryptedQrModalOpen,
    isDecryptedQrRevealed, setIsDecryptedQrRevealed,
    decryptedQrStatus, setDecryptedQrStatus,
    textInputRejected, setTextInputRejected,
    textSecretSeedStatus,
    toast,
    outputTextForQr,
    passwordMeetsPolicy,
    shamirEnabled, setShamirEnabled,
    passkeyEnabled, setPasskeyEnabled,
    passkeySupported,
    shamirThreshold, shamirCount, shareFields, shareDraft, shareError,
    sharesNeedPassword, setSharesNeedPassword,
    issuedShares, setIssuedShares,
    stripsCarryBackup, setStripsCarryBackup,
    backupFitsOnStrip,
    rehearsalOpen, setRehearsalOpen,
    workflow, dispatchWorkflow, savedAccess, savedRule, passkeyNotice, backupDiffers, exportsStarted, accessRule, steps, verifyDiffers,
    operationToken, isCurrentOperation, recordExport,
    rehearsalInput, setRehearsalInput,
    rehearsalPassword, setRehearsalPassword,
    rehearsalInputRejected, setRehearsalInputRejected,
    rehearsal,
    rehearsalLines,
    sealedPeek,
    printoutFindings,
    printoutBusy,
    printoutInputRef,
    cameraOpen, setCameraOpen,
    cameraAvailable,
    receipt,
    wipeAck,
    decryptPeek,
    issuedSharesRef,
    paperVault, setPaperVault,
    useShares, setUseShares,
    usePasskey, setUsePasskey,
    shareInput, setShareInput,
    shareInputRejected,
    shareLines,
    handleShareInputChange,
    revealingPassword,
    handleTextSecretChange,
    handlePasswordChange,
    cancelOperation,
    clearSensitiveState,
    wipeGeneration,
    resetState,
    wipeNow,
    hasSecretsOnScreen,
    keepOpen,
    handleModeChange,
    handleInputTypeChange,
    requestInputTypeChange, inputSwitchAsk, confirmInputSwitch, cancelInputSwitch,
    handleQrImageFiles,
    isImageFile,
    handleSeedWordsChange,
    currentDoor,
    openDoor,
    openInheritance,
    handleFileChange,
    saveToDisk,
    workerAvailable,
    limits,
    saveProgress,
    saveCommitting,
    pendingSave,
    savedDecrypt,
    savePendingFile,
    discardPendingSave,
    createdDigest: created?.digest ?? null,
    generatePassword,
    generatePassphrase,
    clearClipboardNow,
    handleCopy,
    generateKeyFile,
    keyFileGenerated,
    downloadKeyFileAgain,
    hiResQrRef,
    handleDownloadQrCode,
    decryptedQrHiResRef,
    handleDownloadDecryptedQr,
    processData,
    handleUseKeyFileChange,
    getPasswordStrengthColor,
    blockedByPasswordPolicy,
    blockedByMissingKeyFile,
    isProcessButtonDisabled,
    inspectorPlan,
    rehearsalStamp,
    printPaperVault,
    downloadContainer,
    rehearseFromPaper,
    handleRehearsalInputChange,
    runRehearsal,
    commandBarCommands,
    activePage,
    navigateWorkspace,
    pageCopy,
    navItems,
    checkPrintout,
    returnToBackupTest,
  };
}
