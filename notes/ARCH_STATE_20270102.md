# C-qUR Architectural State & First-Principles Synthesis (2027-01-02)

- **Author / Maintainer:** C-qUR (https://github.com, United States - Remote, Central Time)
- **Baseline Commit:** cdcfbb6 (Zero-Hopper canonical rename, 112/112 unit tests passing, PREFLIGHT_SEALED, STERILIZE_SEALED)
- **Timestamp:** 2027-01-02T02:03:00-06:00

## 1. First-Principles Substrate Reduction
1. **Substrate 1 - Hardware & Physical Bounds (Biology):** Hard resource, memory, energy, and clock limits established at startup.
2. **Substrate 2 - State History (Experiences):** Raw interaction traces, state deltas, and observed outcomes over time.
3. **Derived Layer - Compiled Invariants (Policy / Ethics):** Rules (H-01..H-05 / .cqur policies) are compiled derivatives distilled from verified experience and lifted upstream to protect future execution without over-fitting single noisy events ("digital autoimmunity" prevented via calibrated refractory cooldowns and self-tolerance).

## 2. Two-Stage Dataflow & Double-Cone ("Hourglass") Topology
- **Two-Stage Dataflow (Sharded Packets -> Upstream State Lift):**
  1. Decompose incoming streams into bounded tom slices across isolated slots.
  2. Lift only high-signal, verified state deltas upstream into a bounded forward memory envelope.
- **Double-Cone ("Hourglass") Mediation:**
  - **Upper Cone (Wide Intake):** High-entropy exploration and intent parsing.
  - **Deterministic Kernel Waist (C-qUR Core):** Minimal, mathematically airtight capability boundary enforcing Band 0..3, single-use linear leases (H-05), taint-latched attenuation (H-04), and canonical path confinement (H-01..H-02).
  - **Lower Cone (Wide Output):** Uninhibited expression once invalid/destructive trajectories are pruned at the waist.
- **Output Membrane Rule (DIAG-20270102-0136):** Internal reasoning scratchpads (Band 0..1) must be deterministically stripped in Pass 2 (Attenuate) and never bleed across the boundary into external emission (Band 2..3).

## 3. Canonical 4-Milestone Engineering Roadmap
- **Milestone 1 (Completed - cdcfbb6):** Single-lane compiled policy DSL (cqur-lang), multi-target transpiler (JSON IR, C23, Blood, Python MCP), lock-free C23 SPSC shared-memory monitor, OS Job Object / POSIX process-group containment, and Merkle audit receipts (112/112 unit tests green).
- **Milestone 2 (Next):** K=4 non-bleeding parallel shared-memory lanes (Lane 0 Explore, Lane 1 Verify, Lane 2 Compact, Lane 3 Actuate) with zero shared mutable state and C-qUR fulcrum bridges mediating every cross-lane transfer.
- **Milestone 3:** Orthogonal cross-sectional global snapshots (Chandy-Lamport slice markers) producing synchronized multi-lane Merkle receipts without halting forward execution.
- **Milestone 4:** Bare-metal Ring 0 MMU capability microkernel (QEMU) and 1-cycle Verilog bus-arbiter gate (Verilator) enforcing containment at the hardware level.
