import { useEffect, useId, useState } from "react";

// Run from the four outer contacts to the die, then up through the glass.
// Coordinates share the board's 1536 × 1024 viewBox.
const feeds = [
  "M0 282 323 489H350L446 551 598 470 758 556V267",
  "M1536 275 1156 512H1129L1060 553 916 470 758 556V267",
  "M0 974 321 790H405L758 594V267",
  "M1536 999 1195 794H1118L758 594V267",
];
const shield = "M758 69 Q816 110 889 121 V216 Q889 328 758 395 Q627 328 627 216 V121 Q700 110 758 69Z";

/** Mounted only for the authenticated, matching file. The effect is decorative.
 * Its settled state is the default, including when motion stops mid-stroke. */
export function VerifiedSeal({ running }: { running: boolean }) {
  const id = useId();
  const [animate, setAnimate] = useState(() => running && !window.matchMedia("(prefers-reduced-motion: reduce)").matches);
  useEffect(() => {
    if (!running) setAnimate(false);
    const media = window.matchMedia("(prefers-reduced-motion: reduce)");
    const settle = () => { if (media.matches) setAnimate(false); };
    media.addEventListener("change", settle);
    return () => media.removeEventListener("change", settle);
  }, [running]);
  return <svg className="kc-matched" data-animate={animate && running} aria-hidden="true" viewBox="0 0 1536 1024" fill="none">
    <defs>
      <linearGradient id={id + "-face"} x1="0" y1="0" x2=".75" y2="1">
        <stop stopColor="#64daff"/><stop offset=".36" stopColor="#187aff"/>
        <stop offset=".7" stopColor="#0d45c9"/><stop offset="1" stopColor="#061e69"/>
      </linearGradient>
      <linearGradient id={id + "-rim"} x1=".1" y1="0" x2=".85" y2="1">
        <stop stopColor="white"/><stop offset=".32" stopColor="#7ddcff"/>
        <stop offset=".56" stopColor="white"/><stop offset=".8" stopColor="#4aa9ff"/><stop offset="1" stopColor="#bcffff"/>
      </linearGradient>
      <radialGradient id={id + "-glow"}>
        <stop stopColor="#69eaff"/><stop offset=".48" stopColor="#077aff" stopOpacity=".53"/>
        <stop offset="1" stopColor="#005fff" stopOpacity="0"/>
      </radialGradient>
      <clipPath id={id + "-clip"}><path d={shield}/></clipPath>
    </defs>
    <ellipse cx="758" cy="293" rx="490" ry="307" fill={`url(#${id}-glow)`}/>
    <g className="kc-inrush" stroke="#bcfaff" strokeWidth="10" strokeLinecap="round">
      {feeds.map(d => <path key={d} d={d} pathLength="100"/>)}
    </g>
    <g className="kc-orbit" stroke="#80ebff">
      <ellipse cx="758" cy="258" rx="246" ry="95" strokeWidth="3"/>
      <ellipse cx="758" cy="258" rx="266" ry="104" strokeWidth="8" strokeDasharray="2 12"/>
      <path d="M474 258a284 113 0 0 1 129-94M1042 258a284 113 0 0 1-129 94" strokeWidth="6"/>
      <circle cx="512" cy="258" r="8" fill="white"/><circle cx="1004" cy="258" r="8" fill="white"/>
    </g>
    <g className="kc-bloom" stroke="#a7f7ff">
      <ellipse cx="758" cy="258" rx="270" ry="115" strokeWidth="4"/>
      <ellipse cx="758" cy="258" rx="294" ry="126" strokeWidth="2"/>
    </g>
    <g className="kc-shield">
      <path d={shield} fill="#06378f" stroke="#239cff" strokeWidth="14" transform="translate(0 6)"/>
      <path d={shield} fill={`url(#${id}-face)`} stroke={`url(#${id}-rim)`} strokeWidth="9"/>
      <path d="M758 88V371Q646 309 646 216V137Q711 126 758 88" fill="#9bfbff" opacity=".16"/>
      <path d={shield} transform="translate(758 232) scale(.88) translate(-758 -232)" stroke="#b7f4ff" opacity=".68" strokeWidth="3"/>
      <path className="kc-tick" d="m693 226 44 44 88-92" stroke="white" strokeWidth="27" strokeLinecap="round" strokeLinejoin="round" pathLength="1"/>
      <g clipPath={`url(#${id}-clip)`}>
        <path className="kc-polish" fill="white" d="M518 55h63L414 414h-63ZM595 55h12L440 414h-12Z"/>
      </g>
    </g>
  </svg>;
}
