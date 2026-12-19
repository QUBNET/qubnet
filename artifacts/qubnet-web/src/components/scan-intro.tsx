import { Link } from 'wouter';
import { ArrowUpRight, Blocks, FileBadge, Radio, Wallet } from 'lucide-react';

// Stepped contours keep the beacon crisp at different panel widths.
export function ScanIntro() {
  return <section className="scan-sunset">
    <svg viewBox="0 0 174 84" aria-hidden="true" shapeRendering="crispEdges">
      <defs>
        <radialGradient id="afterglow" cx="52%" cy="52%" r="65%"><stop stopColor="#fff2a5"/><stop offset=".36" stopColor="#ffa65b"/><stop offset=".77" stopColor="#dc613e"/><stop offset="1" stopColor="#c64a2c"/></radialGradient>
        <pattern id="halftone" width="3" height="3" patternUnits="userSpaceOnUse"><rect width=".55" height=".55" fill="#fff6d6"/></pattern>
      </defs>
      <rect width="174" height="84" fill="url(#afterglow)"/><rect width="174" height="49" fill="url(#halftone)" opacity=".35"/>
      <path fill="#fff5bc" d="M68 50V39h1v-3h2v-3h2v-2h3v-2h4v-1h9v1h4v2h3v2h2v3h2v3h1v11z"/>
      <path fill="#ffd28c" d="M43 26h10v-2h5v-2h9v2h5v2h7v1H43zM92 35h5v-2h9v-2h6v4zM145 14h8v-2h4v-2h13v2h4v3h-29z"/>
      <path fill="#ed8145" d="M0 51V34h42v3h7v3h6v3h7v2h10v2h11v4zm93 0v-4h9v-3h9v-3h9v-5h25v-4h8v-5h6v-4h15v28z"/>
      <path fill="#bd4935" d="M0 53V41h37v2h9v2h10v3h7v2h10v3zm100 0v-3h12v-3h16v-4h15v-3h10v-4h7v-4h6v-3h8v24z"/>
      <path fill="#ed7745" d="M0 53h174v31H0z"/>
      {Array.from({length:46},(_,i)=><rect key={i} x={35+i*37%87} y={54+i*19%30} width={3+i*7%13} height=".7" fill={i%3?'#ffb366':'#ac4137'}/>)}
      {[26,17,22,13,17,7,12,6,9,4].map((w,i)=><rect key={i} x={84-w/2+i%3} y={53+i*2.6} width={w} height="1.3" fill="#ffe29c"/>)}
      <path fill="#843039" d="M88 84v-5h9v-4h6v-6h7v-5h5v-5h7v-4h25v-6h7v-5h11v-6h9v46z"/>
      <path fill="#431c31" d="M97 84v-3h8v-5h6v-7h8v-4h9v-8h20v-4h9v-6h10v-4h7v41zM0 84V61h31v4h8v4h6v3h10v4h6v4h10v4z"/>
      <path fill="#fff7bc" opacity=".6" d="M126 24L50 14v17l76-4z"/>
      <path fill="#42182a" d="M118 60v-6h2V42h1V31h-3v-3h3v-8h-2v-2h3v-2h3v-2h3V9h2v5h3v2h3v2h3v2h-2v8h3v3h-3v11h1v12h2v6z"/>
      <path fill="#fe8a47" d="M123 18h3v-2h5v2h3v1h-11zM122 32h13v6h-13zm-1 14h15v7h-15z"/>
      <path fill="#ffedb4" d="M123 21h12v7h-12zM122 38h13v8h-14v-4h1zm-1 15h16v5h-17v-3h1z"/>
      <path fill="#fff" d="M124 22h5v5h-5z"/><path fill="#722031" d="M130 32h5v11h1v11h1v4h-7zm-6 20h3v6h-3zm1-13h2v4h-2z"/>
      <path stroke="#ffba68" fill="none" d="M118 27v-3h3m16 0h3v3m-21 3h10m-9 30h-5v4h-6v4h-5"/>
      {[ [153,54,1],[161,51,1.4],[169,50,2],[146,57,.8],[112,64,.6],[54,79,1],[40,71,1.6] ].map(([x,y,k])=><path key={x} transform={`translate(${x} ${y}) scale(${k})`} fill="#42182b" d="M-1 0v-3h-4v-2h2v-3h-1v-1h2v-3h-1v-1h2v-4h2v4h2v1H2v3h2v1H3v3h2v2H1v3z"/>)}
      <path stroke="#fff4cb" fill="none" d="M86 12h2v1h2v-1h2m6 6h2v1h2v-1h2M68 8v4m-2-2h4m78 11v4m-2-2h4"/>
    </svg>
    <div className="relative"><div className="flex items-center gap-2 font-mono text-xs"><Radio size={17}/> Solana · Read-only</div>
    <h1>Wallet overview</h1><p>See which keys control your assets and where you rely on Ed25519.</p></div>
  </section>;
}

export function ScanGuide(){
  return <section className="scan-guide"><h2>What the scan covers</h2><div>
    {([
      [Wallet,'Holdings & accounts','Check SOL, token balances and delegated permissions.','/accounts'],
      [Blocks,'Programs & CPI','Trace program calls and review upgrade authorities.','/programs'],
      [FileBadge,'PQC readiness','Compare signing options against NIST standards.','/standards'],
    ] as const).map(([Icon,label,body,href])=><Link key={href} href={href}><strong><Icon size={17}/>{label}<ArrowUpRight size={15}/></strong><p>{body}</p></Link>)}
  </div></section>;
}
