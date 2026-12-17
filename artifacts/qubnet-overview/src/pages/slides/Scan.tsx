export default function Scan() {
  return (
    <div className="w-screen h-screen overflow-hidden relative grid-paper text-text font-body">
      <div className="absolute top-[5vh] left-[6vw] right-[6vw] flex items-center justify-between font-mono text-[1.5vw] uppercase tracking-[0.12em] text-muted"><div className="flex items-center gap-[0.8vw]"><svg viewBox="0 0 32 32" className="w-[2vw] h-[2vw]" aria-hidden="true"><rect x="1" y="1" width="30" height="30" rx="3" fill="none" stroke="#f25a22" strokeWidth="2" /><circle cx="15" cy="15" r="7" fill="none" stroke="#141a2e" strokeWidth="2.4" /><path d="M19 19 L26 26" stroke="#f25a22" strokeWidth="3" strokeLinecap="square" /></svg><span>Qubnet</span></div><span>Scan · 03/08</span></div>
      <div className="absolute left-0 top-0 h-full w-[36vw] bg-primary text-navy flex flex-col justify-end px-[6vw] pb-[10vh]">
        <h2 className="font-display font-bold text-[4.8vw] leading-[1] tracking-tight">Start with a read-only scan</h2>
        <p className="mt-[3vh] text-[2vw] leading-snug font-medium">Scans require only public addresses or transaction signatures.</p>
      </div>
      <div className="absolute left-[42vw] right-[6vw] top-[18vh] flex flex-col">
        <div className="py-[3vh] border-b border-line">
          <p className="text-[2.1vw] leading-snug"><span className="font-mono text-[1.9vw] text-primary">Wallets:</span> review holdings, delegates and available transaction history.</p>
        </div>
        <div className="py-[3vh] border-b border-line">
          <p className="text-[2.1vw] leading-snug"><span className="font-mono text-[1.9vw] text-primary">Programs:</span> inspect upgrade authorities and calls between programs.</p>
        </div>
        <div className="py-[3vh]">
          <p className="text-[2.1vw] leading-snug"><span className="font-mono text-[1.9vw] text-primary">Transactions:</span> trace signatures, instructions and balance changes.</p>
        </div>
      </div>
    </div>
  );
}
