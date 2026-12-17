export default function Vote() {
  return (
    <div className="w-screen h-screen overflow-hidden relative grid-paper text-text font-body">
      <div className="absolute top-[5vh] left-[6vw] right-[6vw] flex items-center justify-between font-mono text-[1.5vw] uppercase tracking-[0.12em] text-muted"><div className="flex items-center gap-[0.8vw]"><svg viewBox="0 0 32 32" className="w-[2vw] h-[2vw]" aria-hidden="true"><rect x="1" y="1" width="30" height="30" rx="3" fill="none" stroke="#f25a22" strokeWidth="2" /><circle cx="15" cy="15" r="7" fill="none" stroke="#141a2e" strokeWidth="2.4" /><path d="M19 19 L26 26" stroke="#f25a22" strokeWidth="3" strokeLinecap="square" /></svg><span>Qubnet</span></div><span>Multisig · 04/08</span></div>
      <h2 className="absolute left-[6vw] top-[15vh] w-[70vw] font-display font-bold text-[4.6vw] leading-[1] tracking-tight">A 2-of-3 vote can mean two different things</h2>
      <div className="absolute left-[6vw] right-[6vw] top-[40vh] grid grid-cols-2 gap-[4vw]">
        <div>
          <div className="flex gap-[1vw]"><div className="w-[3.4vw] h-[3.4vw] rounded-full flex items-center justify-center font-mono text-[1.5vw] border-[0.3vw] border-navy text-navy">Ed</div><div className="w-[3.4vw] h-[3.4vw] rounded-full flex items-center justify-center font-mono text-[1.5vw] border-[0.3vw] border-navy text-navy">Ed</div><div className="w-[3.4vw] h-[3.4vw] rounded-full flex items-center justify-center font-mono text-[1.5vw] bg-accent text-paper">PQ</div></div>
          <p className="mt-[3vh] text-[2.1vw] leading-snug">Two Ed25519 voters and one post-quantum voter: <span className="font-semibold text-primary">the classical keys alone can approve.</span></p>
        </div>
        <div>
          <div className="flex gap-[1vw]"><div className="w-[3.4vw] h-[3.4vw] rounded-full flex items-center justify-center font-mono text-[1.5vw] border-[0.3vw] border-navy text-navy">Ed</div><div className="w-[3.4vw] h-[3.4vw] rounded-full flex items-center justify-center font-mono text-[1.5vw] bg-accent text-paper">PQ</div><div className="w-[3.4vw] h-[3.4vw] rounded-full flex items-center justify-center font-mono text-[1.5vw] bg-accent text-paper">PQ</div></div>
          <p className="mt-[3vh] text-[2.1vw] leading-snug">One Ed25519 voter and two post-quantum voters: <span className="font-semibold text-accent">every approval requires at least one post-quantum vote.</span></p>
        </div>
      </div>
      <p className="absolute left-[6vw] right-[6vw] bottom-[9vh] border-t border-line pt-[2.4vh] text-[1.9vw] text-muted leading-snug">Qubnet reads Squads v4 voting permissions and keeps unrecognized signers in the unknown category.</p>
    </div>
  );
}
