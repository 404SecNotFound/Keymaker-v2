/**
 * Where the top bar's "Download for offline use" dialog sends people.
 *
 * In `lib/` rather than in the component so the browser suite can import the
 * three URLs without loading React, and check that the two anchors still name
 * headings that exist (`tests/browser/offline-download.spec.ts`). The repository
 * address is written out here for the same reason: `encryptor/shared.ts` pulls
 * in the whole crypto core, and the spec asserts the two spellings agree.
 *
 * Nothing here is a path under this app, so none of it depends on the base path
 * the page is served from, and none contains a version number: `/releases/latest`
 * is GitHub's redirect to whichever release is newest.
 */
const REPO = "https://github.com/404SecNotFound/Keymaker-v2";

export const OFFLINE_RELEASE_URL = `${REPO}/releases/latest`;
/** The section of docs/VERIFYING.md that checks a tagged release. */
export const OFFLINE_VERIFY_URL = `${REPO}/blob/main/docs/VERIFYING.md#the-same-check-against-a-tagged-release`;
/** The README section that extracts a release and serves it locally. */
export const OFFLINE_SERVE_URL = `${REPO}#three-ways-to-run-this-and-what-each-one-costs`;
