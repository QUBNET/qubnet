import type { ReactNode } from "react";
import { Panel, Th } from "@/components/bits";

// Mirrors the deductions in the server's scoring; a test keeps the two in step.
export const SCORE_WEIGHTS: [string, number, string][] = [
  ["Funded wallet with a public Ed25519 key", 30, "once"],
  ["Empty wallet with a public Ed25519 key", 10, "once"],
  ["Non-standard Ed25519 address", 15, "once"],
  ["Unexpected token account ownership", 10, "per token account"],
  ["Active token delegate", 12, "per token account"],
  ["Outside close authority on a token account", 10, "per token account"],
  ["Sensitive Token-2022 extensions", 8, "per token account"],
  ["Upgradeable program controlled by a single key", 16, "per program"],
  ["Other upgradeable program", 8, "per program"],
  ["Program with a high failure rate", 5, "per program"],
  ["Program using elliptic-curve verification", 6, "per program"],
];

const Ext = ({ href, children }: { href: string; children: ReactNode }) => (
  <a className="text-primary underline" href={href} target="_blank" rel="noreferrer">{children}</a>
);

const list = "list-disc pl-5 space-y-1.5";

export default function About() {
  return (
    <div className="space-y-3 text-[13px] leading-relaxed max-w-4xl">
      <h1 className="font-display text-2xl font-bold uppercase tracking-wide">About Qubnet</h1>

      <Panel kicker="01" title="What it is">
        <div className="space-y-2">
          <p>Qubnet is the migration checklist for Solana teams: a read-only tool that shows which keys, authorities and multisigs still depend on Ed25519. Paste a public address or connect a wallet. Scans never ask for a signature.</p>
          <p>It checks wallet keys, programs and upgrade authorities, holdings, stake and durable-nonce authorities, transactions and Squads v4 multisigs. It can look for BN254 system calls in the programs a wallet uses, and map the keys that control a program ID. It can also watch for changes to upgrade, multisig and token authorities. It also has an experimental ML-DSA-44 identity studio.</p>
          <p>Designed by Samuele Piccinelli, a quantum computing researcher.</p>
          <p>Contact: <a className="text-primary underline" href="mailto:Samuele.Piccinelli@ibm.com">Samuele.Piccinelli@ibm.com</a></p>
          <p className="flex flex-wrap gap-4">
            <Ext href="https://research.ibm.com/people/samuele-piccinelli">IBM profile</Ext>
            <Ext href="https://orcid.org/0000-0003-3782-7565">ORCID</Ext>
            <Ext href="https://github.com/spicciinelli">GitHub</Ext>
          </p>
          <p className="text-muted-foreground">Qubnet is an independent project. It is not affiliated with or endorsed by IBM or Solana.</p>
        </div>
      </Panel>

      <Panel kicker="02" title="Privacy">
        <ul className={list}>
          <li>Every address, program ID or transaction signature you scan goes to Qubnet's server, which looks it up through a Solana RPC provider. For Mainnet this can be a third-party provider such as Helius. If that provider will not search stake or nonce accounts, the address also goes to Solana's public endpoint.</li>
          <li>A custom RPC URL also goes to the server. These URLs often contain API keys. Local and private IP addresses are blocked.</li>
          <li>Qubnet's server log records the request method, path without its query string, status and timing. It does not record request bodies, so it does not record scanned addresses or custom RPC URLs. Replit keeps published-app logs for 30 days. RPC and hosting providers keep their own records, which Qubnet does not control.</li>
          <li>Authority watch saves your approved baseline in this browser, without the RPC URL. While Qubnet is open, the watched addresses are sent to the server for each check.</li>
          <li>Comparing saved reports happens in your browser. Full JSON and Markdown exports include the address, balances and RPC endpoint. The redacted summary leaves those out.</li>
          <li>In the Signing Studio, the ML-DSA-44 private key stays in the tab and is discarded when you leave. Publishing a memo is signed in your own wallet.</li>
          <li>Replit analytics loads on every page of the published site and reads the page URL, referrer, screen size and language. If you open a transaction from scan results, its signature is part of that URL.</li>
          <li>Google Fonts receives your IP address. The hosting platform may set a cookie to route requests.</li>
        </ul>
      </Panel>

      <Panel kicker="03" title="Methodology">
        <div className="space-y-3">
          <p><b>Risk label:</b> the highest severity among the findings: critical, then high, then medium, otherwise low.</p>
          <p><b>Readiness score:</b> a heuristic out of 100, calculated on the server. Higher is better.</p>
          <p className="font-mono bg-muted p-2">score = max(10, 100 − sum of deductions)</p>
          <div className="overflow-x-auto">
            <table className="w-full text-[12px]">
              <thead className="border-b border-border"><tr><Th>Issue</Th><Th className="text-right">Points</Th><Th>Counted</Th></tr></thead>
              <tbody className="divide-y divide-border">
                {SCORE_WEIGHTS.map(([label, points, unit]) => (
                  <tr key={label}><td className="px-3 py-1">{label}</td><td className="px-3 text-right font-mono">{points}</td><td className="px-3">{unit}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
          <p>Because token issues count for every account, wallets with many tokens can reach the minimum quickly, including through unwanted tokens. When older history pages are added, the report shows the lowest page score. The weights are Qubnet's own, not a standard.</p>
          <p><b>Findings cover</b> Ed25519 key exposure, normal versus program-derived addresses, upgradeable programs, token delegates and close authorities, and Token-2022 extensions.</p>
          <p><b>Limits:</b> a scan reads only part of a wallet's history and can be incomplete if RPC lookups fail or are rate-limited. Each score states how many transactions it covers. Reports are guidance, not certification.</p>
        </div>
      </Panel>

      <p><a className="text-primary underline" href={`${import.meta.env.BASE_URL}docs`}>API documentation</a></p>

      <Panel kicker="04" title="Standards and roadmap">
        <ul className={list}>
          <li>NIST <Ext href="https://csrc.nist.gov/pubs/fips/203/final">FIPS 203</Ext>, <Ext href="https://csrc.nist.gov/pubs/fips/204/final">FIPS 204</Ext>, <Ext href="https://csrc.nist.gov/pubs/fips/205/final">FIPS 205</Ext>, FIPS 206 (draft) and <Ext href="https://csrc.nist.gov/pubs/sp/800/208/final">SP 800-208</Ext></li>
          <li>Solana SIMD-0376 and SIMD-0385</li>
          <li><Ext href="https://solana.com/news/solana-accelerates-post-quantum-roadmap-to-february-including-consensus">Solana's post-quantum roadmap</Ext>: as of 24 December 2026, post-quantum signatures and consensus safety are targeted for February 2027. Targets can change.</li>
        </ul>
      </Panel>
    </div>
  );
}
