// Model application-level approval data, retaining native signatures including the fee payer.
export function mixedFit(wireBytes: number) {
  const signatures = 666 + 2420;
  const total = wireBytes + signatures;
  const totalWithKeys = total + 897 + 1312;
  return { signatures, total, remaining: 4096 - total, fits: total <= 4096, totalWithKeys, fitsWithKeys: totalWithKeys <= 4096 };
}
