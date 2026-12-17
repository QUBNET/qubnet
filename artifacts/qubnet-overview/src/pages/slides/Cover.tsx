export default function Cover() {
  return (
    <div className="w-screen h-screen overflow-hidden relative grid-dark text-paper font-body">
      <div className="absolute right-0 top-0 h-full w-[34vw] bg-primary" />
      <div className="absolute right-[6vw] top-1/2 -translate-y-1/2 w-[22vw] h-[22vw]"><svg viewBox="0 0 32 32" className="w-full h-full" aria-hidden="true"><rect x="1" y="1" width="30" height="30" rx="3" fill="none" stroke="#f25a22" strokeWidth="2" /><circle cx="15" cy="15" r="7" fill="none" stroke="#141a2e" strokeWidth="2.4" /><path d="M19 19 L26 26" stroke="#f25a22" strokeWidth="3" strokeLinecap="square" /></svg></div>
      <div className="absolute left-[6vw] top-[8vh] font-mono text-[1.5vw] uppercase tracking-[0.14em] text-paper/60">PQC audit instrument · Solana</div>
      <div className="absolute left-[6vw] bottom-[12vh] w-[52vw]">
        <h1 className="font-display font-bold text-[11vw] leading-[0.9] tracking-tight">Qubnet</h1>
        <p className="mt-[4vh] text-[2.4vw] leading-snug text-paper/85" style={{ textWrap: "balance" }}>Quantum exposure analysis and post-quantum identity proofs for Solana</p>
      </div>
    </div>
  );
}
