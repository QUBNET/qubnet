export default function Receipt() {
  return (
    <div className="w-screen h-screen overflow-hidden relative grid-paper text-text font-body">
      <div className="absolute top-[5vh] left-[6vw] right-[6vw] flex items-center justify-between font-mono text-[1.5vw] uppercase tracking-[0.12em] text-muted"><div className="flex items-center gap-[0.8vw]"><svg viewBox="0 0 32 32" className="w-[2vw] h-[2vw]" aria-hidden="true"><rect x="1" y="1" width="30" height="30" rx="3" fill="none" stroke="#f25a22" strokeWidth="2" /><circle cx="15" cy="15" r="7" fill="none" stroke="#141a2e" strokeWidth="2.4" /><path d="M19 19 L26 26" stroke="#f25a22" strokeWidth="3" strokeLinecap="square" /></svg><span>Qubnet</span></div><span>Receipts · 07/08</span></div>
      <h2 className="absolute left-[6vw] top-[15vh] font-display font-bold text-[4.6vw] leading-[1] tracking-tight">What does a Mainnet receipt prove?</h2>
      <div className="absolute left-[6vw] right-[6vw] top-[38vh] grid grid-cols-3 gap-[2vw]">
        <div className="border-t-[0.4vh] border-accent pt-[2.4vh]">
          <div className="font-mono text-[1.6vw] text-accent">Local</div>
          <p className="mt-[1.6vh] text-[2.1vw] leading-snug">Local verification checks the signatures against the public record.</p>
        </div>
        <div className="border-t-[0.4vh] border-navy pt-[2.4vh]">
          <div className="font-mono text-[1.6vw] text-navy">Memo</div>
          <p className="mt-[1.6vh] text-[2.1vw] leading-snug">A wallet-approved Mainnet memo publishes the record hash for a network fee.</p>
        </div>
        <div className="border-t-[0.4vh] border-primary pt-[2.4vh]">
          <div className="font-mono text-[1.6vw] text-primary">Finalized</div>
          <p className="mt-[1.6vh] text-[2.1vw] leading-snug">A finalized memo confirms publication.</p>
        </div>
      </div>
      <div className="absolute left-0 right-0 bottom-0 h-[20vh] bg-primary text-navy flex items-center px-[6vw]">
        <p className="font-display font-bold text-[3.4vw] leading-tight">It does not verify ML-DSA on-chain.</p>
      </div>
    </div>
  );
}
