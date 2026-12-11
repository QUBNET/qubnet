"""The IBM Quantum side: show the threat, don't carry it out.

Two things live here:

1. resource_estimate(): a back-of-envelope count of the logical qubits and
   Toffoli gates Shor's algorithm would need to break ed25519's 255-bit curve,
   next to what today's hardware offers. The gap is the whole point: the key is
   "breakable in principle" but far out of reach now. Figures follow the public
   literature (Roetteler et al. for the scaling; Google Quantum AI's 2026
   resource estimates for the near-term framing). These are estimates, labelled
   as such.

2. shor_demo(): a genuine but TINY Shor run -- order-finding for a 4-bit modulus
   -- on Qiskit's Aer simulator. It demonstrates the mechanism (period finding)
   on a number small enough to simulate. It does not scale to real keys and is
   not meant to. Pass backend="ibm" with a saved account to run the same tiny
   circuit on real IBM hardware via https://quantum.cloud.ibm.com/ .

Nothing here touches a real Solana key.
"""

from __future__ import annotations

import math
from fractions import Fraction
from dataclasses import dataclass


@dataclass
class Estimate:
    target: str
    classical_bits: int
    logical_qubits_needed: int
    toffoli_gates_needed: float
    today_best_physical_qubits: int
    verdict: str


def resource_estimate(curve_bits: int = 255) -> Estimate:
    """Rough Shor cost to recover a private key from a public ed25519 key.

    Elliptic-curve discrete log with Shor scales about 6n logical qubits and
    ~O(n^3) Toffoli gates for an n-bit curve (Roetteler et al., 2017). These are
    LOGICAL qubits; error correction multiplies physical qubits by 1000x or more.
    Today's largest machines are ~1000-2000 noisy physical qubits, nowhere near.
    """
    n = curve_bits
    logical = 6 * n + 10          # ~1540 logical qubits for n=255
    toffoli = 500 * n**3          # order-of-magnitude, ~8.3e9 for n=255
    today_physical = 2000         # order of the largest 2026 devices
    verdict = (
        "Breakable in principle, not in practice. Recovering one ed25519 key "
        f"needs ~{logical} error-corrected logical qubits (millions of physical "
        "qubits with today's codes). No machine is within many orders of "
        "magnitude. The exposure is real but future-dated -- which is why the "
        "fix is to migrate keys, not to wait."
    )
    return Estimate("ed25519 (Solana)", n, logical, float(toffoli),
                    today_physical, verdict)


def distributed_estimate() -> dict:
    """Latency of a NETWORKED attack, per Khattar, Zalcman, Ekera, Babbush and
    Gidney, "Quantum attacks on elliptic curve cryptography within the block
    times of most cryptocurrencies" (arXiv:2612.13694, Dec 2026).

    The paper splits Shor's discrete-log attack into a pre-key phase (machines
    are primed before the target key is known) and a post-key phase (run once the
    public key is seen). Spreading the post-key phase over a primed fleet cuts
    the time-to-key from many sequential operations to one.

    These are the PAPER'S OWN ESTIMATES for secp256k1 on an assumed fast-clock
    superconducting architecture. They are not demonstrated, and no such fleet
    exists. They are NOT estimates for ed25519 (Solana); the attack class is the
    same, but the paper gives no ed25519 numbers.
    """
    recovery_s = 21
    block_times_s = {"bitcoin": 600, "ethereum": 12, "solana": 0.4}
    return {
        "source": "arXiv:2612.13694",
        "curve_estimated": "secp256k1",
        "machines_quantum_networked": 13,
        "machines_classically_networked": 37,
        "key_recovery_seconds": recovery_s,
        "bitcoin_on_spend_success": {"single_machine_before": 0.61, "networked": 0.96},
        "applies_directly_to": ["bitcoin", "ethereum"],
        "not_estimated_for": ["solana (ed25519)"],
        "blocks_per_recovery": {c: round(recovery_s / t, 2)
                                for c, t in block_times_s.items()},
        "design_consequence": (
            "A break measured in seconds cannot be answered by a reactive "
            "switch. Keys must be migrated, or the tripwire pre-armed, before "
            "such machines exist. Hashed addresses are safe only until they spend."
        ),
        "caveat": "Paper's estimates on hypothetical hardware; primed machines "
                  "can be reused against many keys.",
    }


def _continued_fraction_period(measured: int, q: int, N: int, a: int) -> int | None:
    """Recover a candidate period r from a phase measurement."""
    if measured == 0:
        return None
    frac = Fraction(measured, q).limit_denominator(N)
    r = frac.denominator
    if r > 0 and pow(a, r, N) == 1:
        return r
    return None


def shor_demo(N: int = 15, a: int = 7, shots: int = 2048, backend: str = "aer") -> dict:
    """Tiny Shor order-finding, demonstrating period finding on a simulator.

    Default N=15, a=7 has order r=4, so 15 factors as gcd(7^2 -/+ 1, 15) = 3, 5.
    This is the smallest meaningful Shor instance and the mechanism is identical
    to the one that (at enormous scale) threatens elliptic-curve keys.
    """
    from qiskit import QuantumCircuit, transpile

    if math.gcd(a, N) != 1:
        raise ValueError("a and N must be coprime")

    n_count = 8  # counting qubits for the phase estimate

    def c_amod15(power: int) -> "QuantumCircuit":
        # Controlled multiplication by a mod 15, a in {2,7,8,11,13}.
        U = QuantumCircuit(4)
        for _ in range(power):
            if a in (2, 13):
                U.swap(2, 3); U.swap(1, 2); U.swap(0, 1)
            if a in (7, 8):
                U.swap(0, 1); U.swap(1, 2); U.swap(2, 3)
            if a == 11:
                U.swap(1, 3); U.swap(0, 2)
            if a in (7, 11, 13):
                for q in range(4):
                    U.x(q)
        gate = U.to_gate()
        gate.name = f"{a}^{power} mod 15"
        return gate.control()

    qc = QuantumCircuit(n_count + 4, n_count)
    for q in range(n_count):
        qc.h(q)
    qc.x(n_count)  # set work register to |1>
    for q in range(n_count):
        qc.append(c_amod15(2**q), [q] + list(range(n_count, n_count + 4)))

    # inverse QFT on the counting register
    def iqft(circ, n):
        for j in range(n // 2):
            circ.swap(j, n - j - 1)
        for j in range(n):
            for m in range(j):
                circ.cp(-math.pi / float(2 ** (j - m)), m, j)
            circ.h(j)

    iqft(qc, n_count)
    qc.measure(range(n_count), range(n_count))

    if backend == "ibm":
        # Runs the SAME circuit on real IBM hardware. Needs the user's saved
        # account (see README). Imported lazily so the simulator path has no
        # dependency on it.
        from qiskit_ibm_runtime import QiskitRuntimeService, SamplerV2
        service = QiskitRuntimeService()  # reads the user's saved credentials
        hw = service.least_busy(operational=True, simulator=False)
        tqc = transpile(qc, hw)
        result = SamplerV2(hw).run([tqc], shots=shots).result()
        counts = result[0].data.c.get_counts()
        where = hw.name
    else:
        from qiskit_aer import AerSimulator
        sim = AerSimulator()
        tqc = transpile(qc, sim)
        counts = sim.run(tqc, shots=shots).result().get_counts()
        where = "aer-simulator"

    q = 2**n_count
    periods = {}
    for bits, c in counts.items():
        measured = int(bits, 2)
        r = _continued_fraction_period(measured, q, N, a)
        if r:
            periods[r] = periods.get(r, 0) + c
    best_r = max(periods, key=periods.get) if periods else None

    factors = None
    if best_r and best_r % 2 == 0:
        x = pow(a, best_r // 2, N)
        f1, f2 = math.gcd(x - 1, N), math.gcd(x + 1, N)
        if 1 < f1 < N or 1 < f2 < N:
            factors = sorted({f1, f2} - {1, N})

    return {
        "backend": where,
        "N": N, "a": a,
        "recovered_period": best_r,
        "factors": factors,
        "note": "Mechanism demo on a 4-bit modulus. Does not scale to real keys.",
    }
