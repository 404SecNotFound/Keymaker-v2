"use client";

import { portable } from "@/lib/portable";

/**
 * Guided mode: the Encrypt form, one step at a time.
 *
 * Nothing here is a second form. The fields, the Encrypt button and the
 * receipt are the ones the single-page view shows; `secret-form.tsx` marks
 * each with `data-guide`, and a stylesheet rule hides the parts that are not
 * the current screen. This file adds what a walk-through needs around them:
 * a heading that says what to do now, and Back and Next.
 *
 * Next follows the same evidence the step list does (`workflowSteps`), so the
 * guide never lets someone past a step the page cannot see is done. The one
 * rule of its own is on the password step: a generated password must have
 * been shown, because the field is masked and the password is cleared once
 * the backup is sealed.
 */
import { useEffect, useRef, type RefObject } from "react";
import { ArrowLeft, ArrowRight, KeyRound, ShieldCheck, FilePlus2 } from "lucide-react";
import { MIN_TYPED_LENGTH } from "@/lib/password-policy";
import { Button } from "@/components/ui/button";
import { fileJourneyScreen } from "./file-journey";
import { useEncryptorContext } from "./context";
import { GUIDE_SCREENS, GUIDE_SCREENS_DECRYPT, type GuideScreen } from "./use-encryptor-state";

const TITLE: Record<GuideScreen, string> = {
  content: "Choose what to protect",
  access: "Set the password",
  review: "Check it, then encrypt",
  "saved-copy": "Save your backup",
  recovery: "Test that it opens",
};

const HELP: Record<GuideScreen, string> = {
  content: "Pick a file, type a note, or enter a seed phrase. It is encrypted in this tab and is not uploaded.",
  access: "This password opens the backup later. Nobody can recover it for you, so keep it somewhere safe.",
  review: "Read how the backup will open. If it is right, encrypt.",
  "saved-copy": "The backup exists only in this tab until you save it. Download it or print the paper vault now.",
  recovery: "A backup is only useful if it opens. Check the copy you saved before you rely on it.",
};

/** The Save step after a file was sealed: it has already been downloaded. */
const HELP_SAVED_FILE =
  "The encrypted file was downloaded as it was sealed. Find it in your downloads and keep it somewhere safe. Nothing of it is kept in this tab.";

const TITLE_DECRYPT: Partial<Record<GuideScreen, string>> = {
  content: "Load the backup.",
  access: "Say how it opens.",
  review: "Ready to decrypt?",
};

const HELP_DECRYPT: Partial<Record<GuideScreen, string>> = {
  content: "Decrypt a backup or just verify it.",
  access: portable ? "Enter the password or use recovery shares. Passkeys are unavailable in the offline file." : "Enter the password. If you were given recovery shares or a passkey instead, choose that.",
  review: "The decrypted contents will be available on this device.",
};

const screensFor = (mode: string): GuideScreen[] => (mode === "decrypt" ? GUIDE_SCREENS_DECRYPT : GUIDE_SCREENS);

/**
 * What each of the other pages is for and how to use it, shown at the top of
 * the page while the guide is on. These pages are not a sequence of steps, so
 * they get a short how-to rather than Back and Next.
 */
const PAGE_GUIDE: Record<string, { title: string; steps: string[] }> = {
  recovery: {
    title: "How Recovery works",
    steps: [
      "Make a backup on the Encrypt page first. This page then shows what was saved and what has been tested.",
      "Test the saved copy with the password, or with recovery shares if you made them.",
      "If you printed a paper vault, photograph the printed pages here to check that every symbol reads back.",
      "Download the recovery kit and keep it with the backup. It opens backups without this website.",
    ],
  },
  audio: {
    title: "How Audio works",
    steps: [
      "Choose an audio file to carry the backup. MP3, WAV, FLAC and Ogg all work, what you keep is a WAV, and the sound stays playable.",
      "Enter what to protect and a password, then pack it into the WAV.",
      "To get it back, load that WAV on this page and unpack it with the password. The recovery kit reads it too.",
    ],
  },
  tools: {
    title: "How Tools works",
    steps: [
      "Roll real dice and enter each result. The page counts how much randomness you have gathered.",
      "Keep rolling until it says you have enough.",
      "Use the result where you need randomness that no computer chose for you.",
    ],
  },
};

export function GuidePageIntro({ page }: { page: string }) {
  const guide = PAGE_GUIDE[page];
  if (!guide) return null;
  return (
    <section className="km-guide-intro" data-testid="guide-intro" aria-labelledby="guide-intro-title">
      <p className="km-guide-count">Guide</p>
      <h2 id="guide-intro-title">{guide.title}</h2>
      <ol>
        {guide.steps.map((step, i) => (
          <li key={i}>
            <span aria-hidden="true">{i + 1}</span>
            {step}
          </li>
        ))}
      </ol>
    </section>
  );
}

/** These mark the current form, never a successful cryptographic operation. */
export function GuideProgress() {
  const { mode, guideScreen, verifyOnly, inputType, seedMode } = useEncryptorContext();
  const labels: Record<GuideScreen, string> = {
    content: inputType === "file" ? "File" : seedMode && mode === "encrypt" ? "Phrase" : "Text",
    access: "Access",
    review: mode === "encrypt" ? "Encrypt" : verifyOnly ? "Verify" : "Decrypt",
    "saved-copy": "Save",
    recovery: "Test",
  };
  return <ol className="kf-steps" aria-label="Guide progress">
    {screensFor(mode).map((id, index) => (
      <li key={id} aria-current={id === guideScreen ? "step" : undefined}>
        <span className="kf-step-index" aria-hidden="true">{index + 1}</span><span>{labels[id]}</span>
      </li>
    ))}
  </ol>;
}

/** The heading above the current screen's part of the form. */
export function GuideHeading() {
  const state = useEncryptorContext();
  const { guideScreen, mode, receipt } = state;
  const journey = fileJourneyScreen(state);
  const task = mode === "decrypt"
    ? state.verifyOnly ? "Recovery test" : "Decryption"
    : state.inputType === "file" ? "File encryption" : state.seedMode ? "Seed phrase encryption" : "Text encryption";
  const writing = mode === "encrypt" && state.inputType === "text" && guideScreen === "content";
  let title = writing
    ? state.seedMode ? "Enter your phrase." : "Choose what to protect."
    : (mode === "decrypt" && TITLE_DECRYPT[guideScreen]) || TITLE[guideScreen];
  // A sealed file is downloaded as it is written and none of it is kept in
  // the tab, so there is nothing left here to download or print.
  const downloadedAlready = mode === "encrypt" && guideScreen === "saved-copy" && receipt !== null && !receipt.onScreen;
  let help = downloadedAlready
    ? HELP_SAVED_FILE
    : writing ? "Create an encrypted backup on this device."
    : (mode === "decrypt" && HELP_DECRYPT[guideScreen]) || HELP[guideScreen];
  const restore = mode === "decrypt" && !state.verifyOnly && guideScreen === "review";
  if (restore && state.isLoading) {
    title = "Decrypting your backup.";
    help = "Keep this tab open while Keymaker checks the contents.";
  } else if (restore && state.pendingSave) {
    title = "Choose where to save.";
    help = "The first part opened. The rest will be checked as the file is written.";
  } else if (restore && state.restored) {
    title = state.inputType === "file" ? "File decrypted." : "Text decrypted.";
    help = state.slotTableWarning ? "Review the recovery warning below."
      : state.inputType === "text" ? "The contents are ready to view."
      : state.savedDecrypt ? "Your decrypted file was saved." : "Find the decrypted file in your downloads.";
  } else if (restore && state.inputType === "file") {
    help = "Decrypt File creates an unencrypted copy on this device.";
  }
  // A new screen starts at its heading. The step before may have left the
  // page scrolled down to a button, and the next task would open off screen.
  // Focus moves with it, so a screen reader announces the new step.
  const ref = useRef<HTMLDivElement>(null);
  const first = useRef(true);
  const hasFile = !!(state.inputType === "file" && state.file && guideScreen === "content");
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    // On phones the circuit follows the form. Centering the heading would
    // scroll back to the page header just as verification starts.
    const bench = ref.current?.closest(".kf-workbench");
    if (bench && window.matchMedia("(max-width: 525px)").matches) {
      bench.scrollIntoView({ block: "start" });
    } else {
      ref.current?.scrollIntoView({ block: "center" });
    }
    ref.current?.focus({ preventScroll: true });
  }, [guideScreen, hasFile]);
  const accent = journey?.scene === "matched" ? journey.heading.lastIndexOf(" ") + 1 : 0;
  return (
    <div ref={ref} tabIndex={-1} aria-live={restore ? "polite" : undefined} className="km-guide-heading outline-hidden" data-testid="guide-heading">
      <p className="km-guide-count">{task}</p>
      {journey ? <h1 key={journey.heading}>{accent
        ? <>{journey.heading.slice(0, accent)}<span>{journey.heading.slice(accent)}</span></>
        : journey.heading}</h1> : <h1>{title}</h1>}
      <p>{journey?.instruction ?? help}</p>
    </div>
  );
}

/** What the review screen shows above the Encrypt button. */
export function GuideReview() {
  const { inputType, file, textSecret, seedMode, seedWords } = useEncryptorContext();
  const what =
    inputType === "file"
      ? file
        ? file.name
        : "No file chosen yet"
      : !textSecret
        ? "Nothing entered yet"
        : seedMode
          ? `A ${seedWords.length}-word seed phrase`
          : "The text you entered";
  return (
    <p data-testid="guide-review" className="rounded-xl border border-border px-4 py-3 text-[0.78125rem] leading-snug text-muted-foreground">
      Protecting: <span className="text-foreground">{what}</span>
    </p>
  );
}

/** The last screen: the two ways to prove the saved copy opens. */
export function GuideRecovery() {
  const { receipt, returnToBackupTest, steps, savedRule } = useEncryptorContext();
  const recovery = steps.find((st) => st.id === "recovery");
  return (
    <section className="km-form-section space-y-3" data-testid="guide-recovery">
      {recovery && <p className="text-[0.78125rem] leading-snug text-muted-foreground">{recovery.detail}</p>}
      <div className="flex flex-wrap gap-2">
        {!savedRule.combined && (
          <Button variant="outline" onClick={() => returnToBackupTest(false)}>
            <ShieldCheck className="h-4 w-4" />
            Verify with the password{savedRule.keyFile && " and key file"}
          </Button>
        )}
        {receipt?.shares && (
          <Button variant="outline" onClick={() => returnToBackupTest(true)}>
            <KeyRound className="h-4 w-4" />
            Verify with recovery shares{savedRule.combined && " and password"}
            {savedRule.combined && savedRule.keyFile && " plus key file"}
          </Button>
        )}
      </div>
    </section>
  );
}

/** Back and Next, and the reason when Next is not available yet. */
export function GuideNav({ nextRef }: { nextRef: RefObject<HTMLButtonElement | null> }) {
  const context = useEncryptorContext();
  const { guideScreen, setGuideScreen, steps, generated, generatedSeen, isLoading, mode, inputType, file, textSecret, backupExists, receipt, returnToBackupTest } = context;
  const view = fileJourneyScreen(context);
  const screens = screensFor(mode);
  const index = screens.indexOf(guideScreen);
  const state = (id: string) => steps.find((st) => st.id === id)?.state;

  let blocked: string | null = null;
  if (mode === "decrypt") {
    // The step list describes making a backup, so opening one has its own,
    // smaller rule: there has to be a backup loaded before the next step.
    if (guideScreen === "content" && !(inputType === "file" ? file : textSecret)) {
      blocked = "Choose the backup file or paste its text first.";
    }
  } else if (guideScreen === "content" && state("content") !== "done") {
    blocked = inputType === "file" ? "Choose a file to continue."
      : context.compactSeed ? "Compare and confirm the words in Seed phrase to continue."
      : "Enter something to protect first.";
  } else if (guideScreen === "access" && context.keyCheckRequired) {
    blocked = "Check the saved key file under Advanced first.";
  } else if (guideScreen === "access" && context.shareError) {
    blocked = context.shareError;
  } else if (guideScreen === "access" && state("access") !== "done") {
    blocked = "Set a password that meets the policy first.";
  } else if (guideScreen === "access" && generated && !generatedSeen) {
    blocked = "Press Show and write the generated password down first. It cannot be shown again after the backup is sealed.";
  } else if (guideScreen === "saved-copy" && !["started", "done"].includes(state("saved-copy") ?? "")) {
    blocked = "Download the backup or print the paper vault first.";
  }

  // Encrypt is the way forward from the review screen, and the last screen
  // has nowhere further to go. Someone who came Back to review from a backup
  // that is already made needs a way forward that is not sealing it again.
  const encryptIsNext = guideScreen === "review" && !(mode === "encrypt" && backupExists);
  const hasNext = !encryptIsNext && index < screens.length - 1;

  // The empty tray already has one unambiguous action, the file picker.
  if (view && guideScreen === "content" && (!file || context.checkingSavedFile)) return null;
  if (inputType === "file" && guideScreen === "access" && mode === "decrypt" && context.isProcessButtonDisabled()) {
    blocked = context.useShares ? "Add your recovery shares to continue." : "Enter your passphrase or choose another unlock method.";
  }
  const testSavedFile = mode === "encrypt" && inputType === "file" && guideScreen === "saved-copy";
  const showFeedback = !context.keyCheckRequired && view && guideScreen === "access" && mode === "encrypt" && context.password && !generated;
  const label = !view ? "Next" : testSavedFile ? "Verify saved backup"
    : guideScreen === "content" ? (mode === "encrypt" ? "Set passphrase" : "Choose unlock method")
    : guideScreen === "access" ? (mode === "encrypt" ? "Review backup" : "Review check")
    : "View saved backup";
  const another = view?.scene === "matched" && receipt && !receipt.onScreen;
  const retry = view?.scene === "warning" && mode === "decrypt";
  const retryCredentials = retry && !!context.processError;
  const backToFile = view && mode === "decrypt" && guideScreen === "review";
  return (
    <div className="km-guide-nav" data-testid="guide-nav">
      <div className="flex flex-wrap items-center gap-2">
        {index > 0 && (
          <Button
            type="button"
            variant={retryCredentials ? "default" : "outline"}
            className={retryCredentials ? "kf-next" : undefined}
            disabled={isLoading}
            onClick={() => backToFile ? context.retryFileCheck(false) : setGuideScreen(screens[index - 1]!)}
          >
            <ArrowLeft className="h-4 w-4" />
            {retryCredentials ? "Try again" : "Back"}
          </Button>
        )}
        {another && <Button type="button" className="kf-next" onClick={context.protectAnotherFile}>
          <FilePlus2 size={16} aria-hidden="true"/>Protect another file
        </Button>}
        {retry && <Button type="button" className={retryCredentials ? undefined : "kf-next"}
          variant={retryCredentials ? "outline" : "default"} onClick={() => context.retryFileCheck(true)}>
          Choose another file
        </Button>}
        {hasNext && (
          <Button
            type="button"
            className="kf-next"
            ref={nextRef}
            disabled={blocked !== null || isLoading}
            aria-describedby={blocked ? showFeedback ? "password-feedback" : "guide-blocked" : undefined}
            onClick={() => testSavedFile ? returnToBackupTest(context.savedRule.combined) : setGuideScreen(screens[index + 1]!)}
          >
            {label}
            <ArrowRight className="h-4 w-4" />
          </Button>
        )}
      </div>
      {testSavedFile && receipt?.shares && !context.savedRule.combined && <Button type="button" variant="outline" onClick={() => returnToBackupTest(true)}>Test with recovery shares</Button>}
      {hasNext && blocked && !showFeedback && (
        <p id="guide-blocked" data-testid="guide-blocked" className="text-[0.78125rem] leading-snug text-muted-foreground">
          {!context.keyCheckRequired && view && guideScreen === "access" && mode === "encrypt" && !generated ? `Use at least ${MIN_TYPED_LENGTH} characters or generate a passphrase.` : blocked}
        </p>
      )}
    </div>
  );
}
