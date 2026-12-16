// Model application-level approval data, retaining native signatures including the fee payer.
export function mixedFit(wireBytes: number) {
  const signatures = 666 + 2420;
  const total = wireBytes + signatures;
  return { signatures, total, remaining: 4096 - total, fits: total <= 4096 };
}
