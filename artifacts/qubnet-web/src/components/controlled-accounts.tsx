import type { ControlledAccounts } from "@workspace/api-client-react";
import { Addr, Panel, Tag } from "@/components/bits";

const sol = (lamports: number) => `${(lamports / 1e9).toLocaleString("en-US", { maximumFractionDigits: 4 })} SOL`;

export function ControlledAccountsPanel({ data }: { data: ControlledAccounts }) {
  return (
    <Panel kicker="A" title="Stake and durable-nonce authorities" testId="panel-controlled-accounts">
      <div className="grid gap-4 md:grid-cols-2 text-xs">
        <div>
          <p className="font-semibold mb-1">{data.stakeChecked ? `${data.stakeTotal} stake account(s)` : "Stake accounts not checked"}</p>
          <ul className="divide-y divide-border max-h-52 overflow-y-auto">
            {data.stake.map((s) => (
              <li key={s.address} className="flex items-center justify-between gap-2 py-1">
                <Addr value={s.address} />
                <span className="flex items-center gap-1.5">{sol(s.lamports)}{s.isWithdrawer && <Tag tone="primary">withdraw</Tag>}{s.isStaker && <Tag>stake</Tag>}</span>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <p className="font-semibold mb-1">{data.nonceChecked ? `${data.nonceTotal} durable-nonce account(s)` : "Nonce accounts not checked"}</p>
          <ul className="divide-y divide-border max-h-52 overflow-y-auto">
            {data.nonce.map((n) => (
              <li key={n.address} className="flex items-center justify-between gap-2 py-1"><Addr value={n.address} /><span>{sol(n.lamports)}</span></li>
            ))}
          </ul>
        </div>
      </div>
    </Panel>
  );
}
