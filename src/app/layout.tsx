import type {Metadata} from 'next';
import './globals.css';
import { Toaster } from "@/components/ui/toaster"

// Subdirectory the app is served from — "" at a domain root, "/Keymaker-v2"
// on a GitHub Pages project site. Next prefixes its own asset URLs from
// next.config.js, but not <link> tags we write by hand or a path passed to
// serviceWorker.register(), so those are prefixed here.
const BASE = process.env.KEYMAKER_BASE_PATH || '';

// Absolute origin, needed only for social-card metadata: Open Graph requires
// fully-qualified URLs, and a crawler has no page context to resolve a
// relative one against. Overridable so a fork or a custom domain does not
// advertise someone else's host.
const SITE_URL =
  process.env.KEYMAKER_SITE_URL || `https://404secnotfound.github.io${BASE || '/Keymaker-v2'}`;

const DESCRIPTION =
  'Encrypt files, notes and seed phrases entirely in your browser. Argon2id or ' +
  'PBKDF2, AES-256-GCM, ChaCha20-Poly1305 or both chained, in a self-describing ' +
  'authenticated container. No server, no account, no upload — and it keeps working offline.';

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: {
    default: 'Keymaker — client-side encryption that never leaves your browser',
    template: '%s · Keymaker',
  },
  description: DESCRIPTION,
  applicationName: 'Keymaker',
  category: 'security',
  keywords: [
    'client-side encryption',
    'browser encryption',
    'Argon2id',
    'AES-256-GCM',
    'ChaCha20-Poly1305',
    'authenticated encryption',
    'AEAD',
    'PBKDF2',
    'BIP-39',
    'SeedQR',
    'seed phrase backup',
    'offline encryption',
    'file encryption',
    'PWA',
    'open source',
  ],
  authors: [{ name: '404SecNotFound', url: 'https://github.com/404SecNotFound' }],
  creator: '404SecNotFound',
  // The app has no backend and stores nothing, so there is nothing to index
  // beyond the landing page — but it should be findable.
  robots: { index: true, follow: true },
  openGraph: {
    type: 'website',
    url: SITE_URL,
    siteName: 'Keymaker',
    title: 'Keymaker — encrypt everything, trust nothing',
    description: DESCRIPTION,
    images: [
      {
        url: '/og-card.png',
        width: 1200,
        height: 630,
        alt: 'Keymaker — client-side encryption with Argon2id, AES-256-GCM and ChaCha20-Poly1305.',
      },
    ],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Keymaker — encrypt everything, trust nothing',
    description:
      'Client-side encryption for files, notes and seed phrases. Argon2id and chained AEAD ciphers. Nothing ever leaves your browser.',
    images: ['/og-card.png'],
  },
  // Icons and the manifest stay as hand-written <link> tags in <head> below:
  // they already carry the basePath prefix, and declaring them here too would
  // emit a duplicate set.
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark">
      <head>
        {/*
          'wasm-unsafe-eval' is load-bearing for Argon2id: hash-wasm compiles a
          WebAssembly module, and browsers refuse to instantiate WASM unless
          script-src allows it. Without this token the Argon2id path dies
          silently in the production build while PBKDF2 keeps working.

          Note this meta tag is only emitted for production, so `npm run dev`
          has no CSP at all — which is precisely how the omission escaped
          notice. The Node test suite has no CSP either.

          The token permits WASM compilation *only*. It does not enable eval()
          for JavaScript the way 'unsafe-eval' would.
        */}
        {process.env.NODE_ENV === 'production' && (
          <meta
            httpEquiv="Content-Security-Policy"
            content="default-src 'none'; script-src 'self' 'wasm-unsafe-eval' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'none'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'"
          />
        )}
        {/*
          Nothing here lives in a URL, so a referrer could carry nothing — but
          a meta can say so outright, and the outbound links then make the
          same promise whether or not someone remembers rel="noreferrer".
        */}
        <meta name="referrer" content="no-referrer" />
        <link rel="icon" type="image/svg+xml" href={`${BASE}/logo.svg`} />
        <link rel="icon" type="image/x-icon" href={`${BASE}/favicon.ico`} />
        <link rel="manifest" href={`${BASE}/manifest.json`} />
        <link rel="apple-touch-icon" sizes="1024x1024" href={`${BASE}/apple-touch-icon.png`} />
        <meta name="theme-color" content="#090A0C" />
        <meta name="mobile-web-app-capable" content="yes" />
        <meta name="apple-mobile-web-app-capable" content="yes" />
        <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent" />
      </head>
      <body className="font-body antialiased">
        {children}
        <Toaster />
        <script
          dangerouslySetInnerHTML={{
            __html: `
              // A meta CSP cannot carry frame-ancestors and GitHub Pages cannot
              // send X-Frame-Options, so nothing stopped another site framing
              // this page invisibly over a decoy and steering a visitor's
              // clicks through the decrypt and copy flow. The one defence left
              // to the page is to not render inside another document at all.
              // Hidden rather than navigated away: a sandboxed frame can refuse
              // a top-level navigation, but cannot stop a page hiding itself.
              if (window.top !== window.self) {
                document.documentElement.style.display = 'none';
              }

              // The new worker waits rather than taking over (see public/sw.js).
              // This side of the handoff spots it waiting, offers the swap, and
              // performs it only when the user accepts — so a version change can
              // never land in the middle of an encryption.
              if ('serviceWorker' in navigator) {
                // True when this page loaded already under a controller. A
                // controllerchange on such a page means its worker was replaced
                // by a new version — whether this tab accepted the update or
                // another tab did and promoted the worker for every client at
                // once. Either way this tab is now running old page code against
                // a new worker whose cache no longer holds the old chunks, so it
                // must reload. A page that loaded with NO controller is seeing
                // its first worker claim it (first install) and must not bounce
                // a new visitor.
                var hadController = navigator.serviceWorker.controller !== null;
                var reloaded = false;
                // True once this tab's own banner was pressed.
                var accepted = false;

                function offerUpdate(registration) {
                  if (document.getElementById('sw-update-banner')) return;

                  var banner = document.createElement('button');
                  banner.id = 'sw-update-banner';
                  banner.type = 'button';
                  banner.style.cssText = 'position:fixed;bottom:1rem;left:50%;transform:translateX(-50%);z-index:9999;background:#F5F3F1;color:#14120F;padding:0.75rem 1.25rem;border:1px solid rgba(255,255,255,0.18);border-radius:9999px;font:inherit;font-size:0.875rem;font-weight:500;cursor:pointer;';
                  banner.textContent = 'A new version of Keymaker is ready — tap to reload';
                  banner.onclick = function() {
                    // Nothing swaps until this click. Promoting the waiting
                    // worker triggers controllerchange, which reloads the page
                    // onto the new version.
                    accepted = true;
                    banner.disabled = true;
                    banner.textContent = 'Updating…';
                    if (registration.waiting) {
                      registration.waiting.postMessage({ type: 'SKIP_WAITING' });
                    } else {
                      window.location.reload();
                    }
                  };
                  // The announcement lives on a wrapper, not on the button.
                  // role="alert" on the button itself replaced its button
                  // role, and an alert takes no name from its content, so
                  // assistive technology was handed a nameless control (axe
                  // button-name, critical). The wrapper announces the text
                  // when it is inserted. The button inside stays a button.
                  var live = document.createElement('div');
                  live.setAttribute('role', 'alert');
                  live.appendChild(banner);
                  document.body.appendChild(live);
                }

                // Reload whenever a controller that was already in place is
                // replaced — the running version genuinely changed. This fires
                // in the tab that accepted the update and, because promoting the
                // worker claims every client at once, in any other open tab too:
                // those tabs would otherwise keep serving old page code from a
                // cache the new worker has evicted, which fails offline on the
                // next lazily imported chunk. The first-install claim of a page
                // that had no controller is the one case that must not reload,
                // so it does not bounce a first-time visitor.
                navigator.serviceWorker.addEventListener('controllerchange', function() {
                  if (!hadController) { hadController = true; return; }
                  if (reloaded) return;
                  // Another tab accepted the update, and this one is showing
                  // something that exists nowhere else: one-time recovery
                  // shares, a backup not yet saved, or a job that is running.
                  // The app marks that on the root element. A reload here
                  // would destroy it with nobody having asked, so this tab
                  // says what happened and waits to be told. Its page code is
                  // already loaded and keeps working. What it gives up until
                  // it reloads is fetching a part it has not loaded yet while
                  // offline, which is the smaller loss.
                  if (!accepted && document.documentElement.hasAttribute('data-keymaker-holding')) {
                    var held = document.getElementById('sw-update-banner');
                    if (!held) {
                      offerUpdate({ waiting: null });
                      held = document.getElementById('sw-update-banner');
                    }
                    if (held) {
                      held.textContent = 'Keymaker was updated in another tab. Save your work, then tap to reload';
                      held.onclick = function() { window.location.reload(); };
                    }
                    return;
                  }
                  reloaded = true;
                  window.location.reload();
                });

                window.addEventListener('load', function() {
                  navigator.serviceWorker.register('${BASE}/sw.js').then(function(registration) {
                    // Already waiting when this page loaded — an update landed
                    // during a previous visit that was never accepted.
                    if (registration.waiting) offerUpdate(registration);

                    registration.addEventListener('updatefound', function() {
                      var installing = registration.installing;
                      if (!installing) return;
                      installing.addEventListener('statechange', function() {
                        // 'installed' with a controller present means this is a
                        // replacement waiting its turn, not the first install.
                        if (installing.state === 'installed' && navigator.serviceWorker.controller) {
                          offerUpdate(registration);
                        }
                      });
                    });
                  }).catch(function() {
                    // Registration failing costs offline support, nothing else.
                    // The app runs entirely in the page.
                  });
                });
              }
            `,
          }}
        />
      </body>
    </html>
  );
}
