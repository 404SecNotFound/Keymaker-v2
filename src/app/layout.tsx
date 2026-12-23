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
        {/* The inline listener owns the contents of this otherwise empty
            slot. A waiting update can arrive before React hydrates the body. */}
        <div id="sw-update-slot" suppressHydrationWarning dangerouslySetInnerHTML={{ __html: "" }} />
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

              // A replacement waits for consent. Accepting it in any tab
              // changes the controller in every tab. Only idle tabs reload.
              if ('serviceWorker' in navigator) {
                var hadController = navigator.serviceWorker.controller !== null;
                var activating = false;
                var replacementNotice = '';
                var reloaded = false;
                var updateButton;

                function holdingWork() {
                  return document.documentElement.hasAttribute('data-keymaker-holding');
                }

                function showUpdateState() {
                  var held = holdingWork();
                  var message = replacementNotice || 'A new version of Keymaker is ready.';
                  updateButton.disabled = activating || held;
                  updateButton.textContent = activating ? 'Updating…' : message +
                    (held ? ' Finish or clear your work to enable reload.' : ' Reload now');
                }

                function offerUpdate(registration) {
                  if (updateButton) return;
                  updateButton = document.createElement('button');
                  updateButton.id = 'sw-update-banner';
                  updateButton.type = 'button';
                  updateButton.onclick = function() {
                    // Check again even if the observer has not run yet.
                    if (holdingWork() || activating) return;
                    if (!replacementNotice && registration && registration.waiting) {
                      activating = true;
                      showUpdateState();
                      registration.waiting.postMessage({ type: 'SKIP_WAITING' });
                    } else {
                      window.location.reload();
                    }
                  };
                  // Keep the alert role on the wrapper so the button retains
                  // its accessible name and role. Never cover a save control.
                  var live = document.createElement('div');
                  live.setAttribute('role', 'alert');
                  live.appendChild(updateButton);
                  document.getElementById('sw-update-slot').appendChild(live);
                  showUpdateState();
                  new MutationObserver(showUpdateState).observe(document.documentElement, {
                    attributeFilter: ['data-keymaker-holding']
                  });
                }

                navigator.serviceWorker.addEventListener('controllerchange', function() {
                  // Do not bounce a new visitor on the very first install.
                  if (!hadController) { hadController = true; return; }
                  if (reloaded) return;
                  // Work can start even in the accepting tab between the click
                  // and activation. Do not destroy it or auto-reload on clear.
                  if (holdingWork()) {
                    replacementNotice = activating ? 'Update ready.' : 'Keymaker was updated in another tab.';
                    activating = false;
                    offerUpdate(null);
                    showUpdateState();
                    return;
                  }
                  reloaded = true;
                  window.location.reload();
                });

                window.addEventListener('load', function() {
                  navigator.serviceWorker.register('${BASE}/sw.js').then(function(registration) {
                    // The first install can briefly be waiting, or already
                    // control the page when its installed event arrives.
                    // Only a distinct replacement warrants a reload offer.
                    function checkReplacement() {
                      var waiting = registration.waiting;
                      if (registration.active && waiting && waiting !== registration.active &&
                          waiting !== navigator.serviceWorker.controller) {
                        offerUpdate(registration);
                      }
                    }
                    function watchInstallation() {
                      var installing = registration.installing;
                      if (installing) installing.addEventListener('statechange', checkReplacement);
                      checkReplacement();
                    }
                    registration.addEventListener('updatefound', watchInstallation);
                    // register() can resolve partway through an installation.
                    watchInstallation();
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
