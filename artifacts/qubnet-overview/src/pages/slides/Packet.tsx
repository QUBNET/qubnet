export default function Packet() {
  return (
    <div className="w-screen h-screen overflow-hidden relative grid-dark text-paper font-body">
      <div className="absolute top-[5vh] left-[6vw] right-[6vw] flex items-center justify-between font-mono text-[1.5vw] uppercase tracking-[0.12em] text-paper/60"><div className="flex items-center gap-[0.8vw]"><svg viewBox="0 0 32 32" className="w-[2vw] h-[2vw]" aria-hidden="true"><rect x="1" y="1" width="30" height="30" rx="3" fill="none" stroke="#f25a22" strokeWidth="2" /><circle cx="15" cy="15" r="7" fill="none" stroke="#f5f2ec" strokeWidth="2.4" /><path d="M19 19 L26 26" stroke="#f25a22" strokeWidth="3" strokeLinecap="square" /></svg><span>Qubnet</span></div><span>Packet budget · 05/08</span></div>
      <h2 className="absolute left-[6vw] top-[15vh] font-display font-bold text-[4.6vw] leading-[1] tracking-tight">Can both signatures fit in one packet?</h2>
      <div className="absolute left-[6vw] right-[6vw] top-[33vh]">
        <p className="font-mono text-[1.9vw] text-paper/80">Falcon-512: 666 bytes. ML-DSA-44: 2,420 bytes.</p>
        <p className="mt-[2.4vh] font-display font-bold text-[3.6vw] leading-[1.05] tracking-tight"><span className="text-primary">Together: 3,086 bytes,</span> leaving 1,010 bytes under a 4,096-byte budget.</p>
        <div className="mt-[4vh] flex h-[6vh] w-full border border-paper/40 font-mono text-[1.5vw]">
          <div className="w-[16.26%] bg-accent flex items-center px-[0.8vw]">Falcon-512</div>
          <div className="w-[59.08%] bg-primary text-navy flex items-center px-[0.8vw]">ML-DSA-44</div>
          <div className="flex-1 flex items-center px-[0.8vw] text-paper/60">1,010 free</div>
        </div>
        <p className="mt-[4vh] w-[78vw] text-[2vw] leading-snug text-paper/80">Tx Inspector and ASCII Studio add both signatures to the existing packet. New accounts and verifier instructions need more space.</p>
      </div>
    </div>
  );
}
