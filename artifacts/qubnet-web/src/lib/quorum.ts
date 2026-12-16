import type { SquadsPolicy } from "@workspace/api-client-react";

export function votingPolicy(policy: SquadsPolicy) {
  const voters = policy.members.filter((m) => m.permissions & 2);
  const count = (family: string) =>
    voters.filter((m) => m.family === family).length;
  const lattice = count("lattice"),
    hash = count("hash"),
    unknown = count("unknown"),
    classical = count("classical");
  const minimum = Math.max(0, policy.threshold - classical - unknown);
  const label =
    classical >= policy.threshold
      ? "Classical quorum possible"
      : minimum === 0
        ? "Quorum unresolved"
        : classical
          ? "Hybrid voting policy"
          : "PQC vote required";
  return {
    voters: voters.length,
    minimum,
    label,
    lattice,
    hash,
    unknown,
    classical,
  };
}
