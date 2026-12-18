"""The IBM Quantum side: show the threat, don't carry it out.

Two things live here:

1. resource_estimate(): a rough project heuristic for the logical qubits and
   Toffoli gates for a 255-bit Ed25519 curve, with assumptions and the cited
   source scope included in its output. It is not a paper-exact circuit result.

2. shor_demo(): a tiny Shor factoring run for N=15 on Qiskit's Aer simulator.
   It demonstrates period finding, not an elliptic-curve discrete-log attack.
   It does not scale to real keys and is not meant to. Pass backend="ibm" with
   a saved account to run the same tiny circuit on IBM hardware.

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
    source: str
    source_scope: str
    assumptions: str


def resource_estimate(curve_bits: int = 255) -> Estimate:
    """Return a rough Shor cost estimate for the 255-bit Ed25519 curve.

    This function intentionally supports only the Ed25519-sized input. Its
    linear/quadratic-scale coefficients are a rough project heuristic, not a
    circuit-level result quoted from the cited paper.
    """
    if type(curve_bits) is not int or curve_bits != 255:
        raise ValueError("curve_bits must be 255; this estimate models Ed25519 only")

    n = curve_bits
    logical = 6 * n + 10          # ~1540 logical qubits for n=255
    toffoli = 500 * n**3          # order-of-magnitude, ~8.3e9 for n=255
    today_physical = 2000         # order of the largest 2026 devices
    verdict = (
        "Breakable in principle, not in practice. This rough model gives "
        f"~{logical} error-corrected logical qubits for one Ed25519 key. "
        "Physical-qubit overhead depends on the error-correction architecture; "
        "the comparison with today's noisy physical-qubit counts is illustrative, "
        "not an equivalent-resource comparison."
    )
    return Estimate("ed25519 (Solana)", n, logical, float(toffoli),
                    today_physical, verdict,
                    source=(
                        "Roetteler et al. (2017), Quantum resource estimates for "
                        "computing elliptic-curve discrete logarithms, "
                        "arXiv:1706.06752"
                    ),
                    source_scope=(
                        "The cited work studies elliptic-curve discrete-log "
                        "resources. This output is a rough scaling heuristic, "
                        "not a quoted Ed25519-specific circuit estimate."
                    ),
                    assumptions=(
                        "Uses logical_qubits≈6n+10 and Toffoli_gates≈500n^3 "
                        "for n=255; omits circuit optimization, error-correction "
                        "overhead, clock rate, and hardware-specific effects. "
                        "The ~2,000 figure is an illustrative noisy physical-"
                        "qubit reference and is not directly comparable to "
                        "logical qubits."
                    ))


def distributed_estimate() -> dict:
    """Latency of a NETWORKED attack, per Khattar, Zalcman, Ekera, Babbush and
    Gidney, "Quantum attacks on elliptic curve cryptography within the block
    times of most cryptocurrencies" (arXiv:2612.13694, Dec 2026).

    The paper splits Shor's discrete-log attack into a pre-key phase (machines
    are primed before the target key is known) and a post-key phase (run once the
    public key is seen). Spreading the post-key phase over a primed fleet cuts
    the time-to-key from many sequential operations to one.

    The paper's numeric fleet and latency results are for secp256k1 on an
    assumed fast-clock superconducting architecture. It discusses Curve25519 /
    Ed25519 as qualitatively similar, but gives no separate Ed25519 machine
    count or recovery time. No such fleet exists; these are not demonstrated
    results.
    """
    recovery_s = 21
    block_times_s = {"bitcoin": 600, "ethereum": 12}
    return {
        "source": "arXiv:2612.13694",
        "source_scope": (
            "The reported 13-machine quantum-networked and 37-machine "
            "classically-networked results, ~21-second recovery time, and "
            "Bitcoin success probabilities are numeric estimates for "
            "secp256k1 on the paper's assumed hardware."
        ),
        "curve_estimated": "secp256k1",
        "machines_quantum_networked": 13,
        "machines_classically_networked": 37,
        "key_recovery_seconds": recovery_s,
        "bitcoin_on_spend_success": {"single_machine_before": 0.61, "networked": 0.96},
        "applies_directly_to": ["bitcoin", "ethereum"],
        "not_estimated_for": ["solana (ed25519)"],
        "qualitative_ed25519_context": (
            "The paper discusses similarly sized Curve25519/Ed25519 as "
            "qualitatively similar, but provides no separate Ed25519 fleet "
            "size or key-recovery time. Do not apply the 21-second figure "
            "or derived block counts to Solana."
        ),
        "blocks_per_recovery": {c: round(recovery_s / t, 2)
                                for c, t in block_times_s.items()},
        "design_consequence": (
            "A break measured in seconds cannot be answered by a reactive "
            "switch. Keys must be migrated, or the tripwire pre-armed, before "
            "such machines exist. Hashed addresses are safe only until they spend."
        ),
        "assumptions": (
            "Hypothetical fast-clock superconducting architecture; estimates "
            "are from the paper, not measurements. Primed machines can be "
            "reused against many keys."
        ),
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

    The hard-coded circuit supports N=15 with bases 2, 7, 8, 11, or 13.
    Default a=7 has order r=4 and yields factors 3 and 5. This is a factoring
    illustration of period finding, not an elliptic-curve attack circuit.
    """
    if type(N) is not int or N != 15:
        raise ValueError("the hard-coded Shor circuit supports only N=15")
    supported_bases = (2, 7, 8, 11, 13)
    if type(a) is not int or a not in supported_bases:
        raise ValueError(
            "the hard-coded N=15 circuit supports bases a=2, 7, 8, 11, or 13"
        )
    if type(shots) is not int or shots <= 0:
        raise ValueError("shots must be a positive integer")
    if backend not in ("aer", "ibm"):
        raise ValueError("backend must be 'aer' or 'ibm'")

    from qiskit import QuantumCircuit, transpile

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
        "note": (
            "Tiny factoring demonstration of period finding only; not an "
            "elliptic-curve attack circuit and does not scale to real keys."
        ),
    }
