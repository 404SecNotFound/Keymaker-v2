"use client";

/**
 * BIP-0039 English wordlist + validation + SeedQR import and export.
 *
 * Validation enforces all four BIP-0039 invariants:
 *   1. word count ∈ {12, 15, 18, 21, 24}
 *   2. every word is in the canonical English wordlist (2048 words)
 *   3. the entropy bits are encoded correctly (each word → 11-bit index)
 *   4. the trailing checksum bits match the first ENT/32 bits of
 *      SHA-256(entropy)
 *
 * The wordlist source is the canonical BIP-0039 English file at
 *   https://github.com/bitcoin/bips/blob/master/bip-0039/english.txt
 * SHA-256: 2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda
 *
 * NO cryptographic operations from `src/lib/crypto.ts` are touched here.
 * This module is read-only with respect to the user's secret material —
 * it never derives keys, decrypts, or persists anything.
 */

// Embedded as a single space-joined string and split at module load to keep
// source size down (~13 KB vs ~20 KB as 2048 quoted literals).
const WORDLIST_RAW =
  "abandon ability able about above absent absorb abstract absurd abuse access accident account accuse achieve acid acoustic acquire across act action actor actress actual adapt add addict address adjust admit adult advance advice aerobic affair afford afraid again age agent agree ahead aim air airport aisle alarm album alcohol alert alien all alley allow almost alone alpha already also alter always amateur amazing among amount amused analyst anchor ancient anger angle angry animal ankle announce annual another answer antenna antique anxiety any apart apology appear apple approve april arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom attack attend attitude attract auction audit august aunt author auto autumn average avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic basket battle beach bean beauty because become beef before begin behave behind believe below belt bench benefit best betray better between beyond bicycle bid bike bind biology bird birth bitter black blade blame blanket blast bleak bless blind blood blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain car carbon card cargo carpet carry cart case cash casino castle casual cat catalog catch category cattle caught cause caution cave ceiling celery cement census century cereal certain chair chalk champion change chaos chapter charge chase chat cheap check cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk clever click client cliff climb clinic clip clock clog close cloth cloud clown club clump cluster clutch coach coast coconut code coffee coil coin collect color column combine come comfort comic common company concert conduct confirm congress connect consider control convince cook cool copper copy coral core corn correct cost cotton couch country couple course cousin cover coyote crack cradle craft cram crane crash crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard curious current curtain curve cushion custom cute cycle dad damage damp dance danger daring dash daughter dawn day deal debate debris decade december decide decline decorate decrease deer defense define defy degree delay deliver demand demise denial dentist deny depart depend deposit depth deputy derive describe desert design desk despair destroy detail detect develop device devote diagram dial diamond diary dice diesel diet differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease dish dismiss disorder display distance divert divide divorce dizzy doctor document dog doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology economy edge edit educate effort egg eight either elbow elder electric elegant element elephant elevator elite else embark embody embrace emerge emotion employ empower empty enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist enough enrich enroll ensure enter entire entry envelope episode equal equip era erase erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke evolve exact example excess exchange excite exclude excuse execute exercise exhaust exhibit exile exist exit exotic expand expect expire explain expose express extend extra eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee feed feel female fence festival fetch fever few fiber fiction field figure file film filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam focus fog foil fold follow food foot force forest forget fork fortune forum forward fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image imitate immense immune impact impose improve impulse inch include income increase index indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate inner innocent input inquiry insane insect inside inspire install intact interest into invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture left leg legal legend leisure lemon lend length lens leopard lesson letter level liar liberty library license life lift light like limb limit link lion liquid list little live lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main major make mammal man manage mandate mango mansion manual maple marble march margin marine market marriage mask mass master match material math matrix matter maximum maze meadow mean measure meat mechanic medal media melody melt member memory mention menu mercy merge merit merry mesh message metal method middle midnight milk million mimic mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile model modify mom moment monitor monkey monster month moon moral more morning mosquito mother motion motor mountain mouse move movie much muffin mule multiply muscle museum mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation nature near neck need negative neglect neither nephew nerve nest net network neutral never news next nice night noble noise nominee noodle normal north nose notable note nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe obtain obvious occur ocean october odor off offer office often oil okay old olive olympic omit once one onion online only open opera opinion oppose option orange orbit orchard order ordinary organ orient original orphan ostrich other outdoor outer output outside oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda panel panic panther paper parade parent park parrot party pass patch path patient patrol pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people pepper perfect permit person pet phone photo phrase physical piano picnic picture piece pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate play please pledge pluck plug plunge poem poet point polar pole police pond pony pool popular portion position possible post potato pottery poverty powder power practice praise predict prefer prepare present pretty prevent price pride primary print priority prison private prize problem process produce profit program project promote proof property prosper protect proud provide public pudding pull pulp pulse pumpkin punch pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel rebuild recall receive recipe record recycle reduce reflect reform refuse region regret regular reject relax release relief rely remain remember remind remove render renew rent reopen repair repeat replace report require rescue resemble resist resource response result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot robust rocket romance roof rookie room rose rotate rough round route royal rubber rude rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene scheme school science scissors scorpion scout scrap screen script scrub sea search season seat second secret section security seed seek segment select sell seminar senior sense sentence series service session settle setup seven shadow shaft shallow share shed shell sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar simple since sing siren sister situate six size skate sketch ski skill skin skirt skull slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier solid solution solve someone song soon sorry sort soul sound soup source south space spare spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick still sting stock stomach stone stool story stove strategy street strike strong struggle student stuff stumble style subject submit subway success such sudden suffer sugar suggest suit summer sun sunny sunset super supply supreme sure surface surge surprise surround survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then theory there they thing this thought three thrive throw thumb thunder ticket tide tiger tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado tortoise toss total tourist toward tower town toy track trade traffic tragic train transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge usage use used useful useless usual utility vacant vacuum vague valid valley valve van vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version very vessel veteran viable vibrant vicious victory video view village vintage violin virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale what wheat wheel when where whip whisper wide width wife wild will win window wine wing wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth zebra zero zone zoo";

const BIP39_WORDLIST: readonly string[] = WORDLIST_RAW.split(" ");

// Reverse-lookup map: word → index. Built once.
const WORD_INDEX = new Map<string, number>();
BIP39_WORDLIST.forEach((w, i) => WORD_INDEX.set(w, i));

// Sanity check at module-load to fail loudly if the embedded list ever drifts.
if (BIP39_WORDLIST.length !== 2048) {
  // eslint-disable-next-line no-console
  console.error(
    `[bip39] expected 2048 words in BIP-0039 English wordlist, got ${BIP39_WORDLIST.length}`
  );
}
// The list is alphabetical, and `bip39Completions` below relies on that to
// find a prefix's run by binary search. A list that stopped being sorted would
// make completion silently miss words rather than fail, so it is checked here
// beside the count.
for (let i = 1; i < BIP39_WORDLIST.length; i++) {
  if (BIP39_WORDLIST[i - 1]! >= BIP39_WORDLIST[i]!) {
    // eslint-disable-next-line no-console
    console.error(`[bip39] wordlist is not sorted at index ${i}`);
    break;
  }
}

type Bip39ValidationResult =
  | { valid: true; words: string[]; entropyBits: number }
  // `seedShaped` distinguishes "probably a seed phrase with a mistake"
  // (valid word count, at most one unrecognized word) from ordinary text
  // that merely failed validation. The UI uses it to warn about likely
  // transcription errors without nagging on plain-text input.
  | { valid: false; reason: Bip39FailureReason; seedShaped: boolean };

type Bip39FailureReason =
  | "wrong-word-count"
  | "unknown-word"
  | "checksum-mismatch";

const VALID_WORD_COUNTS = new Set([12, 15, 18, 21, 24]);

/**
 * Validate a candidate BIP-39 mnemonic (English wordlist only).
 * Returns the canonical-cased word array on success.
 *
 * The function is async because BIP-39 checksum verification requires
 * SHA-256, which we obtain from `crypto.subtle.digest`.
 */
export async function validateBip39(input: string): Promise<Bip39ValidationResult> {
  const words = input
    .normalize("NFKD")
    .toLowerCase()
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  if (!VALID_WORD_COUNTS.has(words.length)) {
    return { valid: false, reason: "wrong-word-count", seedShaped: false };
  }

  // Write each index straight into the owned buffer. Keep no second
  // list of indices or copy of the entropy for the digest.
  const checksumBits = words.length / 3;
  const entropyBytes = checksumBits * 4;
  const packed = new Uint8Array(entropyBytes + 1);
  let digest: Uint8Array | undefined;
  try {
    let unknown = 0;
    let bit = 0;
    for (const word of words) {
      const index = WORD_INDEX.get(word);
      if (index === undefined) {
        unknown++;
        continue;
      }
      for (let b = 10; b >= 0; b--, bit++) {
        if ((index >> b) & 1) packed[bit >> 3]! |= 0x80 >> (bit & 7);
      }
    }
    if (unknown) return { valid: false, reason: "unknown-word", seedShaped: unknown === 1 };

    digest = new Uint8Array(await crypto.subtle.digest("SHA-256", packed.subarray(0, entropyBytes)));
    if ((packed[entropyBytes]! ^ digest[0]!) >> (8 - checksumBits)) {
      return { valid: false, reason: "checksum-mismatch", seedShaped: true };
    }
    return { valid: true, words, entropyBits: entropyBytes * 8 };
  } finally {
    packed.fill(0);
    digest?.fill(0);
  }
}

/**
 * Word-level helpers for the seed grid.
 *
 * All three answer questions about the *list*, never about a phrase, and none
 * of them goes near the checksum: that stays with `validateBip39`, the one
 * place a whole phrase is judged. They exist so the grid can say which word is
 * wrong and what it was probably meant to be, in words, while it is being
 * typed — the border tint this module used to feed could report that
 * *something* was wrong and nothing more.
 */

/** True when `word` is one of the 2048. Exact: a prefix is not a word. */
export function isBip39Word(word: string): boolean {
  return WORD_INDEX.has(word);
}

/**
 * The list entries that begin with `prefix`, in list order, at most `limit`.
 *
 * The list is alphabetical, so the matches are one contiguous run: a binary
 * search finds where it starts and a walk reads it off. Four letters identify
 * every word uniquely — a property of the list, and the reason a grid can
 * complete a word from its prefix without guessing.
 */
export function bip39Completions(prefix: string, limit = 8): string[] {
  if (!prefix) return [];
  let lo = 0;
  let hi = BIP39_WORDLIST.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (BIP39_WORDLIST[mid]! < prefix) lo = mid + 1;
    else hi = mid;
  }
  const out: string[] = [];
  for (let i = lo; i < BIP39_WORDLIST.length && out.length < limit; i++) {
    const w = BIP39_WORDLIST[i]!;
    if (!w.startsWith(prefix)) break;
    out.push(w);
  }
  return out;
}

/** The picker uses this same lazy English list. Keep all choices reachable:
 * a short word such as "act" may also prefix several longer words. */
export function seedPickerOptions(prefix: string) {
  const words = prefix ? bip39Completions(prefix, BIP39_WORDLIST.length) : BIP39_WORDLIST;
  const letters = new Set<string>();
  if (prefix.length < 4) {
    for (const word of words) {
      const letter = word[prefix.length];
      if (letter) letters.add(letter);
    }
  }
  const choices = words.length <= 3 ? words : isBip39Word(prefix) ? [prefix] : [];
  return { choices, matches: words.length, letters };
}

/**
 * Optimal string alignment distance: Levenshtein plus a swap of two adjacent
 * letters counted as one edit. "abosrb" for "absorb" is the commonest way a
 * word goes wrong at a keyboard, and a metric that scores it as two
 * substitutions ranks other words ahead of the one that was meant.
 *
 * Gives up early once a row's minimum passes `max` — the caller only wants
 * to know whether this candidate beats the best so far.
 */
function osaDistance(a: string, b: string, max: number): number {
  const n = a.length;
  const m = b.length;
  let prev2: number[] = [];
  let prev: number[] = Array.from({ length: m + 1 }, (_, j) => j);
  for (let i = 1; i <= n; i++) {
    const cur: number[] = [i];
    let rowMin = i;
    for (let j = 1; j <= m; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      let v = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + cost);
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        v = Math.min(v, prev2[j - 2]! + 1);
      }
      cur.push(v);
      if (v < rowMin) rowMin = v;
    }
    if (rowMin > max) return max + 1;
    prev2 = prev;
    prev = cur;
  }
  return prev[m]!;
}

/** Length of the opening the two words share. */
function commonPrefix(a: string, b: string): number {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return i;
}

/**
 * The list entry nearest to `word`, or null when nothing is close.
 *
 * Two edits is the ceiling. Past that a suggestion is a guess, and a guess
 * offered in the same voice as a near-miss is worse than no suggestion: the
 * status line says "did you mean", and it has to mean it.
 *
 * Ties go to the candidate that shares the longest opening with what was
 * typed, then to list order. "yelow" is one edit from both "below" and
 * "yellow", and only one of those is what anyone typing it meant: the first
 * letters are the ones people get right, and on this list four of them name
 * a word, so the opening is the better witness than the alphabet.
 */
export function suggestBip39Word(word: string): string | null {
  const MAX_DISTANCE = 2;
  if (!word) return null;
  if (WORD_INDEX.has(word)) return word;
  let best: string | null = null;
  let bestDistance = MAX_DISTANCE + 1;
  let bestPrefix = -1;
  for (const candidate of BIP39_WORDLIST) {
    if (Math.abs(candidate.length - word.length) > MAX_DISTANCE) continue;
    const d = osaDistance(word, candidate, bestDistance);
    if (d > MAX_DISTANCE || d > bestDistance) continue;
    const prefix = commonPrefix(word, candidate);
    if (d < bestDistance || prefix > bestPrefix) {
      bestDistance = d;
      bestPrefix = prefix;
      best = candidate;
    }
  }
  return best;
}

/**
 * Encode a validated BIP-39 mnemonic as a Standard SeedQR payload.
 *
 * Spec: each word's index in the BIP-39 wordlist (0-2047), zero-padded to
 * 4 decimal digits, concatenated. A QR encoder will detect this is all
 * decimal and use numeric mode, which is the most compact.
 *
 *   12 words → 48 digits
 *   24 words → 96 digits
 *
 * Reference: https://github.com/SeedSigner/seedsigner/blob/main/docs/seed_qr/README.md
 */
export function toStandardSeedQR(words: readonly string[]): string {
  let out = "";
  for (const w of words) {
    const idx = WORD_INDEX.get(w);
    if (idx === undefined) {
      throw new Error(`toStandardSeedQR: word "${w}" not in BIP-39 wordlist`);
    }
    out += idx.toString(10).padStart(4, "0");
  }
  return out;
}

export type SeedQrFormat = "standard" | "compact";
export type SeedQrResult = { words: string[] } | { error: string };

/**
 * The scanner owns and clears bytes after this returns. No normalization:
 * leading zeroes are significant, and a malformed Standard code must never
 * fall through to raw entropy. Only the explicit Compact route calls this
 * with a single byte-mode segment.
 */
export async function readSeedQR(bytes: Uint8Array<ArrayBuffer>, format: SeedQrFormat): Promise<SeedQrResult> {
  const words: string[] = [];
  if (format === "standard") {
    if (!VALID_WORD_COUNTS.has(bytes.length / 4) || bytes.some(b => b < 48 || b > 57)) {
      return { error: "Choose one Standard SeedQR with 48, 60, 72, 84 or 96 digits." };
    }
    for (let i = 0; i < bytes.length; i += 4) {
      let index = 0;
      for (let j = 0; j < 4; j++) index = index * 10 + bytes[i + j]! - 48;
      const word = BIP39_WORDLIST[index];
      if (!word) return { error: "A word number is outside the English BIP-39 list. Check the code." };
      words.push(word);
    }
  } else {
    if (bytes.length !== 16 && bytes.length !== 32) {
      return { error: "Choose a 12- or 24-word Compact SeedQR." };
    }
    // Every bit pattern of this length maps to words. Reject ambiguous
    // printable text, even if a QR writer used byte mode for it.
    let text = "";
    try {
      text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch {
      // Arbitrary binary data need not be UTF-8.
    }
    if (text && !/[\x00-\x08\x0e-\x1f]/.test(text)) {
      return { error: "This code looks like text. Use Standard or enter the words manually." };
    }
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    try {
      // Compact omits the checksum. Append its high bits from SHA-256
      // while reading the 11-bit indices, never by transcoding QR text.
      const count = (bytes.length * 3) / 4;
      let bit = 0;
      for (let i = 0; i < count; i++) {
        let index = 0;
        for (let b = 0; b < 11; b++, bit++) {
          const value = bytes[bit >> 3] ?? digest[0]!;
          index = (index << 1) | ((value >> (7 - (bit & 7))) & 1);
        }
        words.push(BIP39_WORDLIST[index]!);
      }
    } finally {
      digest.fill(0);
    }
  }
  const result = await validateBip39(words.join(" "));
  return result.valid
    ? { words: result.words }
    : { error: "The SeedQR checksum does not match. Check the original and scan again." };
}
