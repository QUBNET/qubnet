export default function Keys() {
  return (
    <div className="w-screen h-screen overflow-hidden relative grid-paper text-text font-body">
      <div className="absolute top-[5vh] left-[6vw] right-[6vw] flex items-center justify-between font-mono text-[1.5vw] uppercase tracking-[0.12em] text-muted"><div className="flex items-center gap-[0.8vw]"><svg viewBox="0 0 32 32" className="w-[2vw] h-[2vw]" aria-hidden="true"><rect x="1" y="1" width="30" height="30" rx="3" fill="none" stroke="#f25a22" strokeWidth="2" /><circle cx="15" cy="15" r="7" fill="none" stroke="#141a2e" strokeWidth="2.4" /><path d="M19 19 L26 26" stroke="#f25a22" strokeWidth="3" strokeLinecap="square" /></svg><span>Qubnet</span></div><span>Exposure · 02/08</span></div>
      <h2 className="absolute left-[6vw] top-[15vh] w-[60vw] font-display font-bold text-[5vw] leading-[1] tracking-tight">Which keys can authorize an action?</h2>
      <div className="absolute left-[6vw] right-[6vw] top-[44vh] grid grid-cols-3 gap-[2vw]">
        <div className="border-t-[0.4vh] border-navy pt-[2.4vh]">
          <div className="font-mono text-[1.6vw] text-primary">Ed25519</div>
          <p className="mt-[1.6vh] text-[2.1vw] leading-snug">A standard Solana wallet exposes an Ed25519 public key.</p>
        </div>
        <div className="border-t-[0.4vh] border-navy pt-[2.4vh]">
          <div className="font-mono text-[1.6vw] text-primary">PDA</div>
          <p className="mt-[1.6vh] text-[2.1vw] leading-snug">A program-derived address has no private key of its own.</p>
        </div>
        <div className="bg-navy text-paper p-[1.8vw] -mt-[2vh]">
          <div className="font-mono text-[1.6vw] text-primary">Follow the authority</div>
          <p className="mt-[1.6vh] text-[2.1vw] leading-snug">To assess exposure, follow the voting rules and upgrade authorities behind the address.</p>
        </div>
      </div>
    </div>
  );
}
