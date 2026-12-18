"use client";

/**
 * Dice Entropy Calculator — ported from the Morpheus project (entropy.py).
 *
 * Answers one question: "how many physical dice rolls do I need for N bits
 * of entropy?" Bits per roll = log2(sides); total = rolls × bits per roll.
 * The 128-bit value is treated as a floor and 256-bit as the target, matching
 * the Morpheus framing.
 *
 * This tool computes bits — it does NOT generate seeds. Roll real dice, on
 * an air-gapped device, and record the results yourself.
 */

import { useCallback, useEffect, useMemo, useState } from "react";
import { Dices, Info, TriangleAlert, CheckCircle2, ShieldAlert, ChevronDown } from "lucide-react";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { cn } from "@/lib/utils";
import { useEncryptorContext } from "@/components/encryptor/context";
import { useUpdateHold } from "@/hooks/use-update-hold";

const FLOOR_BITS = 128;
const TARGET_BITS = 256;

// Bounds on the die itself. HTML min/max attributes are a UI affordance, not
// validation — the value still has to be checked here.
const MIN_SIDES = 2;
const MAX_SIDES = 1000;

/**
 * Most rolls we will accept as a hand-tallied count.
 *
 * A 256-bit target needs 100 rolls on a d6 and 60 on a d20. Ten thousand is
 * absurdly generous for something a human physically did, and still far below
 * the range where the arithmetic stops being meaningful.
 *
 * The bound exists because the field was unbounded and `Number.isInteger` is
 * true for 1.25e+27. Pasting a string of roll *values* into the count box —
 * which is an easy mistake, the two fields sit next to each other — produced
 * "3.2e+27 bits" and a cheerful "256-bit target reached". Inflating the number
 * a user is trusting is the one failure this tool must never have.
 */
const MAX_ROLLS = 10_000;

type Verdict = "below" | "floor" | "target";

export function DiceEntropyTool() {
  const [sides, setSides] = useState(6);
  const [targetBits, setTargetBits] = useState<number>(TARGET_BITS);
  const [rollLog, setRollLog] = useState("");
  const [manualRolls, setManualRolls] = useState("");
  useUpdateHold(rollLog.length > 0 || manualRolls.length > 0);
  // The roll-log validator is opt-in; see the note by its markup.
  const [showValidator, setShowValidator] = useState(false);

  // The roll log is a wallet's entropy in the clear, and this panel is
  // force-mounted, so none of the app's wipes could reach it: Wipe now, the
  // idle lock and a tab change all left the faces sitting in a hidden
  // textarea until the page closed. It now clears on the same three
  // occasions the main form does. `wipeGeneration` is the app's count of
  // clears, so every wipe and lock lands here; hidden and pagehide match the
  // audio tool, since a tab that is not being looked at has no use for them.
  const { wipeGeneration } = useEncryptorContext();
  const clearRolls = useCallback(() => {
    setRollLog("");
    setManualRolls("");
  }, []);
  useEffect(() => {
    if (wipeGeneration > 0) clearRolls();
  }, [wipeGeneration, clearRolls]);
  useEffect(() => {
    const onHide = () => {
      if (document.visibilityState === "hidden") clearRolls();
    };
    document.addEventListener("visibilitychange", onHide);
    window.addEventListener("pagehide", clearRolls);
    return () => {
      document.removeEventListener("visibilitychange", onHide);
      window.removeEventListener("pagehide", clearRolls);
    };
  }, [clearRolls]);

  const calc = useMemo(() => {
    // Whether the die size is usable at all, kept as a value rather than
    // silently repaired.
    //
    // This used to read `... ? sides : 6`, so clearing the field (which yields
    // Number("") === 0) or typing 1 quietly computed everything for a six-sided
    // die and displayed the result with no indication that the die shown was
    // not the die used. A user who cleared the box and entered 99 rolls was
    // told "256 bits" about a d6 they had never rolled. For a tool whose only
    // output is an entropy figure the user is asked to trust, inventing the
    // input is the worst thing it can do — and it is exactly the failure class
    // the comment below already warned about for roll tokens.
    const sidesValid = Number.isInteger(sides) && sides >= MIN_SIDES && sides <= MAX_SIDES;
    const validSides = sidesValid ? sides : 0;
    const bitsPerRoll = sidesValid ? Math.log2(validSides) : 0;

    // Count rolls from the log (whitespace/comma/semicolon separated).
    //
    // Every entry must be a physically possible outcome for this die. An
    // earlier version incremented the count for any token it could not parse,
    // so "hello", "0", a 9 on a d6, or a 25 on a d20 each contributed a full
    // roll's worth of entropy to the total. For a tool whose entire output is
    // an entropy estimate, silently counting impossible observations is the
    // one bug that matters most: it inflates the number the user is trusting.
    const tokens = rollLog.split(/[\s,;]+/).filter(Boolean);
    let rolls = 0;
    const invalidEntries: string[] = [];

    for (const token of tokens) {
      // Run-together digits like "46231" mean five rolls — but only for dice
      // whose faces are all single digits, otherwise "12" is ambiguous.
      if (validSides <= 9 && /^\d+$/.test(token) && token.length > 1) {
        const digits = token.split("").map(Number);
        if (digits.every((d) => d >= 1 && d <= validSides)) {
          rolls += digits.length;
        } else {
          invalidEntries.push(token);
        }
        continue;
      }

      // Otherwise the token must be a single face value within range.
      if (/^\d+$/.test(token)) {
        const value = Number(token);
        if (value >= 1 && value <= validSides) {
          rolls += 1;
          continue;
        }
      }
      invalidEntries.push(token);
    }

    // The manual count is a fallback for people who tallied on paper. It only
    // applies when no rolls were logged.
    const manualRaw = manualRolls.trim();
    const manual = Number(manualRaw);
    // Number.isSafeInteger, not Number.isInteger: the latter is true for
    // 1.25e+27, which is how a pasted sequence of faces got treated as a count.
    const manualUsable =
      Number.isSafeInteger(manual) && manual >= 1 && manual <= MAX_ROLLS;

    // Distinguish "typed a silly number" from "pasted the roll values into the
    // wrong box", because the fix differs and only one of them is a mistake
    // about arithmetic. A long run of digits that are all valid faces for this
    // die is the signature of the latter.
    const looksLikeRollValues =
      sidesValid &&
      validSides <= 9 &&
      /^\d+$/.test(manualRaw) &&
      manualRaw.length > 6 &&
      manualRaw.split("").every((d) => Number(d) >= 1 && Number(d) <= validSides);

    const manualRejected = manualRaw.length > 0 && !manualUsable;

    if (rolls === 0 && invalidEntries.length === 0 && manualUsable) {
      rolls = manual;
    }

    const totalBits = rolls * bitsPerRoll;
    // Null, not Infinity, when the die is not a die: the counts divide by
    // bits per roll, which is 0 for an invalid size, and the page printed
    // "Infinity /128" and "Keep rolling, Infinity more 0-sided rolls".
    const rollsFor128 = sidesValid ? Math.ceil(FLOOR_BITS / bitsPerRoll) : null;
    const rollsFor256 = sidesValid ? Math.ceil(TARGET_BITS / bitsPerRoll) : null;
    const rollsNeeded = sidesValid ? Math.ceil(targetBits / bitsPerRoll) : null;
    const progress = Math.min(1, totalBits / targetBits);

    const verdict: Verdict =
      totalBits >= TARGET_BITS ? "target" : totalBits >= FLOOR_BITS ? "floor" : "below";

    return {
      sidesValid,
      manualRejected,
      looksLikeRollValues,
      validSides,
      bitsPerRoll,
      rolls,
      totalBits,
      rollsFor128,
      rollsFor256,
      rollsNeeded,
      progress,
      verdict,
      invalidEntries,
    };
  }, [sides, targetBits, rollLog, manualRolls]);

  /**
   * U21. "1 more rolls" — the last roll before a target is the one most likely
   * to be read, and it was the one sentence that read as unfinished.
   */
  const remaining = calc.rollsNeeded === null ? null : calc.rollsNeeded - calc.rolls;
  const rollWord = remaining === 1 ? "roll" : "rolls";

  const verdictUI = {
    below: {
      icon: ShieldAlert,
      classes: "border-destructive/40 bg-destructive/10 text-destructive",
      title: "Below the 128-bit floor",
      body:
        remaining === null
          ? "Enter how many sides your die has to see how many rolls you need."
          : `Keep rolling — ${remaining} more ${calc.validSides}-sided ${rollWord} to reach your ${targetBits}-bit target.`,
    },
    floor: {
      icon: CheckCircle2,
      classes: "border-warning/40 bg-warning/10 text-warning",
      title: "128-bit floor cleared",
      body:
        targetBits === TARGET_BITS
          ? `You have a secure minimum. ${remaining} more ${rollWord} to reach the 256-bit target.`
          : "You have reached your selected target.",
    },
    target: {
      icon: CheckCircle2,
      classes: "border-success/40 bg-success/10 text-success",
      title: "256-bit target reached",
      body: "Full target entropy achieved. More rolls add margin but are not required.",
    },
  }[calc.verdict];

  const VerdictIcon = verdictUI.icon;

  return (
    <div className="space-y-5">
      <div className="flex items-center gap-2.5">
        <div className="grid h-9 w-9 place-items-center rounded-lg bg-inset text-foreground">
          <Dices className="h-4 w-4" />
        </div>
        <div>
          <h2 className="text-[0.9375rem] font-medium text-structural">Dice Entropy Calculator</h2>
          <p className="text-[0.75rem] text-muted-foreground">
            How many physical dice rolls for 128 / 256 bits of entropy?
          </p>
        </div>
      </div>

      {/* Stacked on a phone: side by side, the Target choice had about 140px
          and its pill labels broke onto two lines. */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <div className="space-y-1.5">
          <Label htmlFor="dice-sides" className="text-[0.8125rem] font-medium text-muted-foreground">
            Dice sides
          </Label>
          <Input
            id="dice-sides"
            type="number"
            min={2}
            max={1000}
            value={Number.isFinite(sides) ? sides : ""}
            onChange={(e) => setSides(e.target.value === "" ? NaN : Number(e.target.value))}
            aria-invalid={!calc.sidesValid}
            aria-describedby={calc.sidesValid ? undefined : "dice-sides-error"}
            className={cn(
              "h-11 rounded-xl bg-inset text-[0.9375rem] focus-visible:ring-0",
              calc.sidesValid
                ? "border-input focus-visible:border-border-strong"
                : "border-destructive/60 focus-visible:border-destructive"
            )}
          />
          {!calc.sidesValid && (
            <p id="dice-sides-error" role="alert" className="text-[0.75rem] leading-snug text-destructive">
              Enter the number of sides on your die, between {MIN_SIDES} and {MAX_SIDES}. No
              entropy is calculated until this is a real die.
            </p>
          )}
        </div>
        <div className="space-y-1.5">
          <Label className="text-[0.8125rem] font-medium text-muted-foreground">Target</Label>
          {/* The shared choice control: selection is exposed as aria-pressed
              and drawn with the design system's selected fill and border,
              like the content-mode choice on the Encrypt form. */}
          <div className="km-choice-track flex gap-0.5 bg-inset p-1" role="group" aria-label="Target">
            {[FLOOR_BITS, TARGET_BITS].map((bits) => (
              <button
                key={bits}
                type="button"
                onClick={() => setTargetBits(bits)}
                aria-pressed={targetBits === bits}
                className="km-input-choice km-choice whitespace-nowrap text-[0.75rem]"
              >
                {bits}-bit{bits === FLOOR_BITS ? " floor" : " target"}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/*
        Count first, outcomes never — unless explicitly asked for.

        This tool computes how many rolls you need. It does not generate seeds,
        so it has no use for the values you rolled. Asking for them anyway put
        seed-equivalent data into React state, the DOM, the browser's process
        memory and the mobile keyboard's learning path, in a tool whose users
        are plausibly rolling real wallet entropy. The cleanest secret is the
        one the application never receives.

        The validator remains available for anyone who wants their sequence
        checked for impossible faces, behind a deliberate opt-in and a warning.
      */}
      <div className="space-y-1.5">
        <Label htmlFor="manual-rolls" className="text-[0.8125rem] font-medium text-muted-foreground">
          Rolls completed
        </Label>
        <Input
          id="manual-rolls"
          type="number"
          min={0}
          value={manualRolls}
          onChange={(e) => setManualRolls(e.target.value)}
          placeholder="0"
          disabled={rollLog.trim().length > 0}
          aria-invalid={calc.manualRejected}
          aria-describedby={calc.manualRejected ? "manual-rolls-error" : undefined}
          className={cn(
            "h-11 rounded-xl bg-inset text-[0.9375rem] focus-visible:ring-0 disabled:opacity-40",
            calc.manualRejected
              ? "border-destructive/60 focus-visible:border-destructive"
              : "border-input focus-visible:border-border-strong"
          )}
        />
        {calc.manualRejected ? (
          <p id="manual-rolls-error" role="alert" className="text-[0.75rem] leading-snug text-destructive">
            {calc.looksLikeRollValues ? (
              <>
                That looks like the faces you rolled, not how many times you rolled.
                Nothing is counted from it. Put the sequence in{" "}
                <strong>Check a roll log</strong> below if you want it validated, or
                enter just the number of rolls here.
              </>
            ) : (
              <>Enter a whole number of rolls between 1 and {MAX_ROLLS.toLocaleString()}.</>
            )}
          </p>
        ) : (
          <p className="text-[0.75rem] text-muted-foreground">
            Just the count. Keymaker does not need — and deliberately does not ask for —
            the values you rolled.
          </p>
        )}
      </div>

      <div className="space-y-1.5">
        <button
          type="button"
          onClick={() => setShowValidator((v) => !v)}
          aria-expanded={showValidator}
          // Only while the panel exists: an idref to nothing is an ARIA error.
          aria-controls={showValidator ? "roll-log-panel" : undefined}
          className="flex w-full items-center justify-between rounded-xl border border-border px-3 py-2.5 text-left text-[0.8125rem] transition-colors hover:border-border-strong"
        >
          <span className="font-medium">
            Check a roll log{" "}
            <span className="font-normal text-muted-foreground">— optional, validates each face</span>
          </span>
          <ChevronDown className={cn("h-4 w-4 text-muted-foreground transition-transform", showValidator && "rotate-180")} />
        </button>

        {showValidator && (
          <div id="roll-log-panel" className="animate-in fade-in-50 space-y-2 rounded-xl border border-warning/40 bg-warning/10 p-3">
            <p className="text-[0.75rem] leading-snug text-warning">
              <TriangleAlert className="mr-1.5 inline h-3.5 w-3.5 align-[-2px]" />
              The sequence you paste here <strong>is</strong> your entropy. It stays on this
              device — nothing is sent anywhere — but it will exist in browser memory and
              may be retained by your keyboard or clipboard. Prefer the count above unless
              you specifically want the faces validated.
            </p>
            <Textarea
              id="roll-log"
              value={rollLog}
              onChange={(e) => setRollLog(e.target.value)}
              placeholder={`e.g. 4 6 2 3 1 … or run together: 46231`}
              rows={3}
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="none"
              autoComplete="off"
              className="rounded-xl border-input bg-inset focus-visible:border-border-strong focus-visible:ring-0"
            />
            {rollLog.trim().length > 0 && (
              <button
                type="button"
                onClick={() => setRollLog("")}
                className="text-[0.75rem] text-muted-foreground underline underline-offset-2 hover:text-foreground"
              >
                Clear the log
              </button>
            )}
          </div>
        )}
      </div>

      {/* Results */}
      <div className="space-y-3 rounded-xl border border-border p-4">
        {/*
          min-w-0 on each cell, because a grid track's default min-width is
          auto — it refuses to shrink below its content, so one long number
          pushes its neighbour out of its column instead of wrapping. That is
          what happened when the count field accepted 1.25e+27: "Total entropy"
          ran straight into "Rolls needed". The values are bounded now, but a
          layout that breaks on unexpected content will break again on the next
          unexpected content.
        */}
        <div className="grid grid-cols-2 gap-x-4 gap-y-2 text-[0.8125rem] sm:grid-cols-4">
          <div className="min-w-0">
            <p className="text-[0.75rem] uppercase tracking-wide text-muted-foreground">Bits / roll</p>
            <p className="truncate font-medium tabular-nums">{calc.bitsPerRoll.toFixed(2)}</p>
          </div>
          <div className="min-w-0">
            <p className="text-[0.75rem] uppercase tracking-wide text-muted-foreground">Rolls counted</p>
            <p className="truncate font-medium tabular-nums">{calc.rolls.toLocaleString()}</p>
          </div>
          <div className="min-w-0">
            <p className="text-[0.75rem] uppercase tracking-wide text-muted-foreground">Total entropy</p>
            <p className="truncate font-medium tabular-nums">
              {calc.totalBits.toFixed(1)} bits
            </p>
          </div>
          <div className="min-w-0">
            <p className="text-[0.75rem] uppercase tracking-wide text-muted-foreground">Rolls needed</p>
            {/* One target per line, named. "50 /128" read as the fraction 50 of
                128, and `truncate` in a phone's two-column grid could cut the
                second figure off entirely. */}
            <p className="font-medium tabular-nums" data-testid="rolls-needed-128">
              {calc.rollsFor128 ?? "n/a"} <span className="font-normal text-muted-foreground">for 128-bit</span>
            </p>
            <p className="font-medium tabular-nums" data-testid="rolls-needed-256">
              {calc.rollsFor256 ?? "n/a"} <span className="font-normal text-muted-foreground">for 256-bit</span>
            </p>
          </div>
        </div>

        {calc.invalidEntries.length > 0 && (
          <div
            role="alert"
            className="animate-in fade-in-50 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-[0.75rem] text-destructive"
          >
            <p className="font-medium">
              {calc.invalidEntries.length} entr{calc.invalidEntries.length === 1 ? "y" : "ies"} ignored —
              not a possible result for a {calc.validSides}-sided die
            </p>
            <p className="mt-1 break-all font-mono text-[0.75rem] opacity-80">
              {calc.invalidEntries.slice(0, 12).join("  ")}
              {calc.invalidEntries.length > 12 && ` … +${calc.invalidEntries.length - 12} more`}
            </p>
            <p className="mt-1.5 opacity-80">
              These contribute no entropy. Correct or remove them so the total reflects
              only real rolls.
            </p>
          </div>
        )}

        <div>
          <div className="mb-1 flex justify-between text-[0.75rem] text-muted-foreground">
            <span>0</span>
            <span>{targetBits}-bit target</span>
          </div>
          <div className="h-2.5 w-full overflow-hidden rounded-full bg-inset">
            <div
              className={cn(
                "h-full rounded-full transition-[width,background-color] duration-300",
                calc.verdict === "target"
                  ? "bg-success"
                  : calc.verdict === "floor"
                    ? "bg-warning"
                    : "bg-destructive"
              )}
              style={{ width: `${(calc.progress * 100).toFixed(1)}%` }}
            />
          </div>
          <div className="mt-1 flex justify-between text-[0.75rem] text-muted-foreground">
            <span className={cn(calc.totalBits >= FLOOR_BITS && "text-warning")}>128-bit floor @ {calc.rollsFor128 ?? "n/a"} rolls</span>
            <span>{calc.progress >= 1 ? "100%" : `${Math.floor(calc.progress * 100)}%`}</span>
          </div>
        </div>

        <div className={cn("flex items-start gap-2.5 rounded-lg border px-3 py-2.5", verdictUI.classes)}>
          <VerdictIcon className="mt-0.5 h-4 w-4 shrink-0" />
          <div>
            <p className="text-[0.8125rem] font-medium text-foreground">{verdictUI.title}</p>
            <p className="mt-0.5 text-[0.75rem] text-muted-foreground">{verdictUI.body}</p>
          </div>
        </div>
      </div>

      {/* Educational context (from Morpheus) */}
      <div className="space-y-2.5 rounded-xl border border-border p-4 text-[0.75rem] leading-relaxed text-muted-foreground">
        <p className="flex items-start gap-2">
          <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-foreground" />
          <span>
            <span className="font-medium text-foreground">Why physical dice?</span> Hardware and
            software random-number generators have failed in the real world — the COLDCARD hardware
            wallet lesson showed that a vendor RNG can be subtly broken or compromised. Physical dice
            survive vendor RNG failures: their entropy comes from physics you can watch, not from a
            chip you must trust.
          </span>
        </p>
        <p className="flex items-start gap-2">
          <TriangleAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-warning" />
          <span>
            Rolls only count if they are <span className="font-medium text-foreground">fair</span> (no
            loaded dice), <span className="font-medium text-foreground">independent</span> (shake well,
            one roll at a time or well-mixed), <span className="font-medium text-foreground">ordered</span> (record
            them in the exact order rolled), and <span className="font-medium text-foreground">private</span> (no
            cameras, no observers).
          </span>
        </p>
        <p className="flex items-start gap-2">
          <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-destructive" />
          <span>
            This calculator computes bits of entropy — it does{" "}
            <span className="font-medium text-foreground">not</span> generate seeds or keys. Perform
            actual seed generation with your recorded rolls on an air-gapped device using dedicated,
            audited software.
          </span>
        </p>
      </div>
    </div>
  );
}
