"use client";

import { useLayoutEffect, useRef, useState } from "react";
import { useMaskOnHide } from "@/hooks/use-mask-on-hide";
import { Camera } from "lucide-react";
import { Dialog, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { SessionDialogContent } from "@/components/encryptor/shared-ui";
import { Button } from "@/components/ui/button";
import { decodeAllQrInFrame } from "@/lib/qr-decode";
import { cameraProgress, describeCameraProgress } from "@/lib/camera-progress";

/**
 * Live camera scanning for a printed backup.
 *
 * Photographing each strip and choosing the files is five steps per strip.
 * Holding the strips up to a camera one after another is one, and this is
 * that: the camera stays open, every code it sees is read, and the dialog
 * says what is in and what is still needed until there is enough, then hands
 * everything to the same routing a scanned image takes.
 *
 * What counts as enough is `cameraProgress`'s rule (src/lib/camera-progress.ts).
 *
 * Nothing is decoded here beyond reading the codes' own headers: no share is
 * combined and no key derived. The frames never leave the page (the CSP has
 * `connect-src 'none'`), and the camera is released the moment the dialog
 * closes, however it closes.
 */

/** How often a frame is read. A camera at 30 fps gives far more than jsqr can
 *  use; a few reads a second is responsive and leaves the page usable. */
const FRAME_INTERVAL_MS = 250;

/** Share camera lifetime and frame pacing, never the two readers' results. */
export function useQrCamera(
  open: boolean,
  onHide: () => void,
  onFrame: (video: HTMLVideoElement, signal: AbortSignal) => Promise<void>
) {
  const videoRef = useRef<HTMLVideoElement>(null);
  const [error, setError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);

  // Commit the close and run layout cleanup before the browser can suspend
  // the page. A new capture always requires another user action.
  useMaskOnHide(() => {
    if (open) onHide();
  });
  useLayoutEffect(() => {
    if (!open) return;
    if (document.hidden) {
      onHide();
      return;
    }
    let stream: MediaStream | null = null;
    let timer: number | undefined;
    let busy = false;
    const controller = new AbortController();
    const { signal } = controller;
    let video: HTMLVideoElement | null = null;
    setError(null);
    setStarting(true);

    (async () => {
      if (!navigator.mediaDevices?.getUserMedia) {
        setError("This browser does not offer a camera to web pages. Photograph the codes and choose the pictures instead.");
        setStarting(false);
        return;
      }
      try {
        stream = await navigator.mediaDevices.getUserMedia({
          video: { facingMode: "environment", width: { ideal: 1280 }, height: { ideal: 720 } },
          audio: false,
        });
      } catch (e) {
        if (signal.aborted) return;
        const name = (e as { name?: string }).name;
        setError(
          name === "NotAllowedError"
            ? "The camera was not allowed. Allow it for this page, or photograph the codes and choose the pictures instead."
            : "No camera could be opened. Photograph the codes and choose the pictures instead."
        );
        setStarting(false);
        return;
      }
      // The permission prompt may finish after close, hide or unmount.
      if (signal.aborted || document.hidden) {
        stream.getTracks().forEach((t) => t.stop());
        if (!signal.aborted) onHide();
        return;
      }
      video = videoRef.current;
      if (!video) {
        stream.getTracks().forEach(t => t.stop());
        return;
      }
      video.srcObject = stream;
      try {
        await video.play();
      } catch {
        if (!signal.aborted) {
          stream.getTracks().forEach(t => t.stop());
          setStarting(false);
          setError("The camera preview could not start. Try choosing an image.");
        }
        return;
      }
      if (signal.aborted) return;
      setStarting(false);

      timer = window.setInterval(async () => {
        if (!video || busy || signal.aborted) return;
        busy = true;
        try {
          await onFrame(video, signal);
        } catch {
          // A frame that fails to read is the next frame's problem.
        } finally {
          busy = false;
        }
      }, FRAME_INTERVAL_MS);
    })();

    return () => {
      controller.abort();
      if (timer !== undefined) window.clearInterval(timer);
      stream?.getTracks().forEach((t) => t.stop());
      if (video) video.srcObject = null;
    };
    // An open camera stays bound to the reader that started it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  return { videoRef, error, starting };
}

export function CameraScanDialog({
  open,
  onOpenChange,
  onDone,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** Everything read, once there is enough or the person stops early. */
  onDone: (codes: string[]) => void;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const codesRef = useRef<string[]>([]);
  const [codes, setCodes] = useState<string[]>([]);
  const { videoRef, error, starting } = useQrCamera(open, () => onOpenChange(false), async (video, signal) => {
    canvasRef.current ??= document.createElement("canvas");
    const read = await decodeAllQrInFrame(video, canvasRef.current);
    if (signal.aborted) return;
    const fresh = read.filter(c => !codesRef.current.includes(c));
    if (!fresh.length) return;
    codesRef.current = [...codesRef.current, ...fresh];
    setCodes(codesRef.current);
    if (cameraProgress(codesRef.current).complete) {
      onDone(codesRef.current);
      onOpenChange(false);
    }
  });

  useLayoutEffect(() => {
    if (!open) return;
    return () => {
      // What was read is key material, and the scratch canvas still holds the
      // last frame of a strip. Both used to live on until the next open reset
      // them; a dialog closed early, or closed by the wipe, left them in place.
      codesRef.current = [];
      setCodes([]);
      const canvas = canvasRef.current;
      canvasRef.current = null;
      if (canvas) {
        canvas.getContext("2d")?.clearRect(0, 0, canvas.width, canvas.height);
        canvas.width = 0;
        canvas.height = 0;
      }
    };
  }, [open]);

  const progress = cameraProgress(codes);
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <SessionDialogContent className="max-w-lg" data-testid="camera-scan">
        <DialogHeader>
          <DialogTitle>Scan with the camera</DialogTitle>
          <DialogDescription>
            Hold each recovery strip or container symbol up to the camera, one after another. Nothing
            leaves this page, and the camera turns off when this closes.
          </DialogDescription>
        </DialogHeader>
        {error ? (
          <p role="alert" className="rounded-md bg-warning/10 px-3 py-2 text-[0.8125rem] text-warning">
            {error}
          </p>
        ) : (
          <div className="overflow-hidden rounded-lg border border-border bg-inset">
            <video
              ref={videoRef}
              muted
              playsInline
              aria-label="Camera preview"
              className="block aspect-video w-full object-cover"
            />
          </div>
        )}
        <div aria-live="polite" data-testid="camera-progress" className="space-y-1 text-[0.8125rem] text-foreground">
          {starting ? <p>Opening the camera…</p> : describeCameraProgress(progress).map((l) => <p key={l}>{l}</p>)}
        </div>
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button
            disabled={codes.length === 0}
            onClick={() => {
              onDone(codesRef.current);
              onOpenChange(false);
            }}
          >
            <Camera className="h-4 w-4" />
            Use what was read
          </Button>
        </div>
      </SessionDialogContent>
    </Dialog>
  );
}
