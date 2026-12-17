export default function Signing() {
  return (
    <div className="w-screen h-screen overflow-hidden relative grid-paper text-text font-body">
      <div className="absolute top-[5vh] left-[6vw] right-[6vw] flex items-center justify-between font-mono text-[1.5vw] uppercase tracking-[0.12em] text-muted"><div className="flex items-center gap-[0.8vw]"><svg viewBox="0 0 32 32" className="w-[2vw] h-[2vw]" aria-hidden="true"><rect x="1" y="1" width="30" height="30" rx="3" fill="none" stroke="#f25a22" strokeWidth="2" /><circle cx="15" cy="15" r="7" fill="none" stroke="#141a2e" strokeWidth="2.4" /><path d="M19 19 L26 26" stroke="#f25a22" strokeWidth="3" strokeLinecap="square" /></svg><span>Qubnet</span></div><span>Signing Studio · 06/08</span></div>
      <h2 className="absolute left-[6vw] top-[15vh] w-[56vw] font-display font-bold text-[4.6vw] leading-[1] tracking-tight">Signing Studio links two keys to one statement</h2>
      <div className="absolute left-[6vw] w-[50vw] top-[42vh] flex flex-col gap-[2.4vh] text-[2.1vw] leading-snug">
        <p><span className="font-mono text-primary mr-[1vw]">1</span>Generate a temporary ML-DSA-44 key in the browser.</p>
        <p><span className="font-mono text-primary mr-[1vw]">2</span>Optionally sign the same identity statement with a Solana wallet.</p>
        <p><span className="font-mono text-primary mr-[1vw]">3</span>Download the public JSON record for independent verification.</p>
      </div>
      <div className="absolute right-[6vw] top-[15vh] bottom-[10vh] w-[30vw] bg-navy text-paper p-[2.4vw] flex flex-col justify-between">
        <svg viewBox="0 0 300 220" className="w-full h-auto" aria-hidden="true">
          <rect x="105" y="10" width="90" height="110" fill="none" stroke="#f5f2ec" strokeWidth="3" />
          <path d="M122 40 H178 M122 60 H178 M122 80 H160" stroke="#f5f2ec" strokeOpacity="0.5" strokeWidth="4" />
          <rect x="15" y="160" width="100" height="50" fill="#f25a22" />
          <rect x="185" y="160" width="100" height="50" fill="none" stroke="#1e7380" strokeWidth="4" />
          <path d="M65 160 L130 120 M235 160 L170 120" stroke="#f5f2ec" strokeWidth="3" strokeDasharray="6 5" />
          <circle cx="45" cy="185" r="10" fill="none" stroke="#141a2e" strokeWidth="4" />
          <path d="M53 185 H95 M85 185 V197" stroke="#141a2e" strokeWidth="4" />
          <circle cx="215" cy="185" r="10" fill="none" stroke="#f5f2ec" strokeWidth="4" />
          <path d="M223 185 H265 M255 185 V197" stroke="#f5f2ec" strokeWidth="4" />
        </svg>
        <div className="flex justify-between font-mono text-[1.5vw] -mt-[1vh]"><span className="text-primary">ML-DSA-44</span><span className="text-paper/70">Solana wallet</span></div>
        <p className="font-display font-semibold text-[2.4vw] leading-tight border-t border-paper/20 pt-[2vh]">The proof links keys. It does not change who controls funds.</p>
      </div>
    </div>
  );
}
