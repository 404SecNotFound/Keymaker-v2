"use client"

import * as React from "react"
import * as DialogPrimitive from "@radix-ui/react-dialog"
import { X } from "lucide-react"

import { cn } from "@/lib/utils"

const Dialog = DialogPrimitive.Root

/*
 * Focus return for dialogs opened from state rather than a Dialog.Trigger.
 *
 * Radix returns focus on close to its trigger, and none of these dialogs has
 * one, so focus fell to <body> and a keyboard user was sent back to the top of
 * the page (WCAG 2.4.3). One listener remembers the last element focused
 * outside any dialog; on close that element gets focus back, unless it has
 * gone, or another dialog is open (a command that opens the recovery kit must
 * not have focus pulled out of it).
 */
let lastOutsideFocus: HTMLElement | null = null
if (typeof document !== "undefined") {
  document.addEventListener(
    "focusin",
    (event) => {
      const target = event.target
      if (target instanceof HTMLElement && target !== document.body && !target.closest('[role="dialog"], [role="alertdialog"]')) {
        lastOutsideFocus = target
      }
    },
    true
  )
}

const focusable = (el: HTMLElement | null): el is HTMLElement =>
  !!el &&
  el.isConnected &&
  el.getClientRects().length > 0 &&
  !(el as HTMLButtonElement).disabled &&
  el.getAttribute("aria-disabled") !== "true"

function restoreOutsideFocus(event: Event, fallback?: () => HTMLElement | null) {
  if (document.querySelector('[role="dialog"][data-state="open"], [role="alertdialog"][data-state="open"]')) return
  // The opener can be disabled by what the dialog did (Encrypt is, once the
  // backup is sealed); focusing it would silently fail and leave <body>.
  let el = focusable(lastOutsideFocus) ? lastOutsideFocus : fallback?.() ?? null
  // A tab activates when it receives focus. If the dialog changed the view
  // (the command bar's "Go to"), the remembered tab is no longer selected,
  // and focusing it would select it again and undo the change. Return to the
  // selected tab of the same list instead.
  if (el?.getAttribute("role") === "tab" && el.getAttribute("aria-selected") !== "true") {
    el = el.closest('[role="tablist"]')?.querySelector<HTMLElement>('[role="tab"][aria-selected="true"]') ?? null
  }
  if (!focusable(el)) return
  event.preventDefault()
  el.focus({ preventScroll: true })
}

/**
 * Compose with a caller's onCloseAutoFocus; the caller can still prevent it.
 * `fallback` names where focus goes when the opener can no longer take it.
 */
function withFocusReturn(handler?: (event: Event) => void, fallback?: () => HTMLElement | null) {
  return (event: Event) => {
    handler?.(event)
    if (!event.defaultPrevented) restoreOutsideFocus(event, fallback)
  }
}

const DialogTrigger = DialogPrimitive.Trigger

const DialogPortal = DialogPrimitive.Portal

const DialogOverlay = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Overlay>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Overlay>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Overlay
    ref={ref}
    className={cn(
      "fixed inset-0 z-50 bg-background/80 data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0",
      className
    )}
    {...props}
  />
))
DialogOverlay.displayName = DialogPrimitive.Overlay.displayName

const DialogContent = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Content>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Content>
>(({ className, children, onCloseAutoFocus, ...props }, ref) => (
  <DialogPortal>
    <DialogOverlay />
    {/* Capped at 90dvh and scrolling, as the shares dialog already did: a
        fixed, centred dialog taller than a phone otherwise put its lower half,
        and its buttons, off-screen with no way to reach them. */}
    <DialogPrimitive.Content
      ref={ref}
      onCloseAutoFocus={withFocusReturn(onCloseAutoFocus)}
      className={cn(
        "fixed left-[50%] top-[50%] z-50 grid max-h-[90dvh] w-full max-w-lg translate-x-[-50%] translate-y-[-50%] gap-4 overflow-y-auto border bg-card p-6 duration-200 data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0 data-[state=closed]:zoom-out-95 data-[state=open]:zoom-in-95 data-[state=closed]:slide-out-to-left-1/2 data-[state=closed]:slide-out-to-top-[48%] data-[state=open]:slide-in-from-left-1/2 data-[state=open]:slide-in-from-top-[48%] sm:rounded-lg",
        className
      )}
      {...props}
    >
      {children}
      <DialogPrimitive.Close className="absolute right-4 top-4 rounded-sm opacity-70 ring-offset-background transition-opacity hover:opacity-100 focus:outline-hidden focus:ring-2 focus:ring-ring focus:ring-offset-2 disabled:pointer-events-none data-[state=open]:bg-accent data-[state=open]:text-muted-foreground">
        <X className="h-4 w-4" />
        <span className="sr-only">Close</span>
      </DialogPrimitive.Close>
    </DialogPrimitive.Content>
  </DialogPortal>
))
DialogContent.displayName = DialogPrimitive.Content.displayName

const DialogHeader = ({
  className,
  ...props
}: React.HTMLAttributes<HTMLDivElement>) => (
  <div
    className={cn(
      "flex flex-col space-y-1.5 text-center sm:text-left",
      className
    )}
    {...props}
  />
)
DialogHeader.displayName = "DialogHeader"

const DialogTitle = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Title>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Title>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Title
    ref={ref}
    className={cn(
      "text-lg font-medium leading-none tracking-tight",
      className
    )}
    {...props}
  />
))
DialogTitle.displayName = DialogPrimitive.Title.displayName

const DialogDescription = React.forwardRef<
  React.ElementRef<typeof DialogPrimitive.Description>,
  React.ComponentPropsWithoutRef<typeof DialogPrimitive.Description>
>(({ className, ...props }, ref) => (
  <DialogPrimitive.Description
    ref={ref}
    className={cn("text-sm text-muted-foreground", className)}
    {...props}
  />
))
DialogDescription.displayName = DialogPrimitive.Description.displayName

const DialogClose = DialogPrimitive.Close

export {
  withFocusReturn,
  Dialog,
  DialogClose,
  DialogPortal,
  DialogOverlay,
  DialogTrigger,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
}
