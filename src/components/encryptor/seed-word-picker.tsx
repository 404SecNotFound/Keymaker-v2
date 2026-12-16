"use client";

import { useLayoutEffect, useRef, useState } from "react";
import { ChevronLeft, ChevronRight, Delete, Keyboard } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { cn } from "@/lib/utils";
import { useEncryptorContext } from "./context";

const alphabet = Array.from("abcdefghijklmnopqrstuvwxyz");

export function SeedWordPicker({ warningId }: { warningId: string }) {
  const { seedDialog, setSeedDialog, operationToken, setShowTextSecret, bip39, isLoading } = useEncryptorContext();
  const trigger = useRef<HTMLButtonElement>(null);
  const open = seedDialog?.kind === "picker";
  return (
    <Dialog open={open} onOpenChange={next => {
      if (next) setShowTextSecret(false);
      setSeedDialog(next ? { kind: "picker", token: operationToken() } : null);
    }}>
      <DialogTrigger asChild>
        <Button type="button" ref={trigger} variant="outline" aria-describedby={warningId}
          className="h-11 w-full bg-inset px-1 text-[0.8125rem] sm:text-sm" disabled={!bip39 || isLoading}>
          <Keyboard aria-hidden="true" /> Pick words
        </Button>
      </DialogTrigger>
      {open && bip39 && <Picker token={seedDialog.token} list={bip39}
        returnFocus={() => trigger.current?.focus({ preventScroll: true })} />}
    </Dialog>
  );
}

// No text input, second phrase or stored draft. One explicit choice writes
// one cell through the grid's existing checksum, confirmation and wipe path.
function Picker({ token, list, returnFocus }: {
  token: number;
  list: typeof import("@/lib/bip39");
  returnFocus: () => void;
}) {
  const { seedWords, handleSeedWordsChange, setSeedDialog, isCurrentOperation } = useEncryptorContext();
  const [index, setIndex] = useState(() => Math.max(0, seedWords.findIndex(word => !word)));
  const [prefix, setPrefix] = useState("");
  const [replacement, setReplacement] = useState("");
  const keyboard = useRef(false);
  const panel = useRef<HTMLDivElement>(null);
  const close = () => setSeedDialog(null);

  useLayoutEffect(() => {
    const hide = () => { if (document.hidden) setSeedDialog(null); };
    document.addEventListener("visibilitychange", hide);
    return () => document.removeEventListener("visibilitychange", hide);
  }, [setSeedDialog]);

  // After a key disables itself or choices disappear, keep keyboard users
  // inside the active controls. Touch never focuses a text field.
  useLayoutEffect(() => {
    if (!keyboard.current) return;
    panel.current?.querySelector<HTMLButtonElement>("[data-pick]:enabled")?.focus({ preventScroll: true });
  }, [prefix, index, replacement]);

  const { choices, matches, letters } = list.seedPickerOptions(prefix);
  const move = (to: number) => {
    setPrefix("");
    setReplacement("");
    setIndex(to);
  };
  const accept = (word: string) => {
    if (!isCurrentOperation(token) || document.hidden || !list.isBip39Word(word)) return;
    const next = seedWords.slice();
    next[index] = word;
    handleSeedWordsChange(next);
    // Leave every occupied cell alone, including partially typed entries.
    const after = next.findIndex((value, i) => !value && i > index);
    const empty = after < 0 ? next.findIndex(value => !value) : after;
    if (empty < 0) close();
    else move(empty);
  };
  const position = `Word ${index + 1} of ${seedWords.length}`;
  const keyStyle = "h-11 min-w-0 touch-manipulation rounded-lg px-0 text-base font-medium text-foreground disabled:text-subtle-foreground";

  return (
    <DialogContent ref={panel} className="max-h-[98dvh] max-w-md gap-1.5 p-3 text-sm sm:gap-3 sm:p-5"
      onKeyDownCapture={() => { keyboard.current = true; }}
      onPointerDownCapture={() => { keyboard.current = false; }}
      onOpenAutoFocus={event => {
        event.preventDefault();
        panel.current?.querySelector<HTMLButtonElement>("[data-pick]:enabled")?.focus({ preventScroll: true });
      }}
      onCloseAutoFocus={event => {
        if (document.querySelector('[role="dialog"][data-state="open"]')) return;
        event.preventDefault();
        returnFocus();
      }}>
      <DialogHeader className="text-left">
        <DialogTitle className="flex items-center gap-2 pr-6">
          <Keyboard className="size-5 text-action" aria-hidden="true" /> Word picker
        </DialogTitle>
        <DialogDescription className="text-[0.8125rem] leading-snug">
          Keep this private. Tap letters, then a word.
        </DialogDescription>
      </DialogHeader>
      <div aria-hidden="true" className="flex gap-1">
        {seedWords.map((word, i) => (
          <span key={i} className={cn("h-1 flex-1 rounded-full", i === index ? "bg-action" : word ? "bg-primary" : "bg-border")} />
        ))}
      </div>
      <div className="flex items-center justify-between gap-1">
        <Button type="button" variant="secondary" className="size-11 p-0" aria-label="Previous word"
          disabled={index === 0 || !!replacement} onClick={() => move(index - 1)}>
          <ChevronLeft aria-hidden="true" />
        </Button>
        <div role="status" aria-atomic="true" className="text-center">
          <p className="font-medium">{position}</p>
          <p className="text-xs text-muted-foreground">{seedWords[index] ? "Already filled" : "Empty"}</p>
        </div>
        <Button type="button" variant="secondary" className="size-11 p-0" aria-label="Next word"
          disabled={index === seedWords.length - 1 || !!replacement} onClick={() => move(index + 1)}>
          <ChevronRight aria-hidden="true" />
        </Button>
      </div>
      {replacement ? (
        <div className="space-y-3 rounded-xl border border-border bg-inset p-4">
          <p className="font-medium"><span role="status">Replace word {index + 1}</span> with “{replacement}”?</p>
          <p className="text-muted-foreground">The previous entry will be overwritten.</p>
          <div className="grid grid-cols-2 gap-2">
            <Button data-pick type="button" variant="secondary" className="h-11 px-1" onClick={() => move(index)}>Keep current</Button>
            <Button type="button" className="h-11 px-1" onClick={() => accept(replacement)}>Replace word</Button>
          </div>
        </div>
      ) : (
        <>
          <div className="flex items-center justify-center gap-2 font-mono text-base text-action" data-testid="picker-prefix">
            <span className="sr-only">Current letters {prefix || "none"}</span>
            {[0, 1, 2, 3].map(i => <span key={i} aria-hidden="true"
              className={cn("w-7 border-b-2 text-center", prefix[i] ? "border-signal" : "border-border")}>{prefix[i] || "\u00a0"}</span>)}
          </div>
          <div className="flex min-h-11 items-center justify-center gap-1.5" role="group" aria-label="Matching words">
            <span role="status" className={choices.length ? "sr-only" : "text-[0.8125rem] text-muted-foreground"}>
              {!prefix ? "Choose the first letter" : choices.length ? `${choices.length} available. Select a word.` : `${matches} matches. Choose another letter.`}
            </span>
            {choices.map(word => (
              <Button key={word} type="button" data-pick className="h-11 min-w-0 flex-1 touch-manipulation px-1"
                onClick={() => seedWords[index] ? setReplacement(word) : accept(word)}>{word}</Button>
            ))}
          </div>
          <div className="grid grid-cols-6 gap-1.5" role="group" aria-label="Letters">
            {alphabet.map(letter => (
              <Button key={letter} data-pick type="button" variant="secondary"
                className={cn(keyStyle, prefix && letters.has(letter) && "border-signal bg-primary/10 text-action")}
                disabled={!letters.has(letter)} onClick={() => setPrefix(prefix + letter)}>{letter.toUpperCase()}</Button>
            ))}
            <Button type="button" variant="outline" className="col-span-2 h-11 px-1"
              disabled={!prefix} onClick={() => setPrefix("")}>Clear letters</Button>
            <Button type="button" variant="outline" aria-label="Delete last letter" className="col-span-2 h-11 px-1"
              disabled={!prefix} onClick={() => setPrefix(prefix.slice(0, -1))}><Delete aria-hidden="true" /></Button>
          </div>
        </>
      )}
      <Button type="button" variant="ghost" className="h-11" onClick={close}>Back to grid</Button>
    </DialogContent>
  );
}
