# Dual-Mode Debug and Blind Run With External Anchored Evaluator

PAW splits execution into **Debug Run** (against **Synthetic Sample** pools with full stdout/stderr) and **Blind Run** (against a **Mapped Data View** inside a network-disabled, read-only container with stdout/stderr routed exclusively to private logs and only coarse failure enums returned to the **External Agent**). By default, official metrics are computed by an immutable, version-locked **Anchored Evaluator** outside the **External Agent**'s editable workspace and passed through a strict-schema **Disclosure Gate**; policy-compliant standard runs are auto-gated without manual per-run approval, escalating to the **Project Owner** only on policy changes or non-standard exports.

## Considered Options

- **Allowing external training code to self-report `metrics.json` as the default**: Retained only as an explicit legacy fallback mode, because external code computing its own metrics risks both low-bandwidth floating-point exfiltration and accidental reward hacking or metric drift.
- **Heavy privacy/benchmark platforms (`SyftBox`/`syft-rds`, `OpenSAFELY`, `Codabench`, `TIRA`)**: Rejected because they impose asynchronous relay servers, rigid directory layouts, web-platform overhead, or mandatory human-in-the-loop review for every routine evaluation.
- **Manual human approval for every single evaluation run**: Retained only as an optional per-project strict toggle (`require_manual_approval`), because requiring manual sign-off on every routine anchored evaluation severely slows agent iteration without adding meaningful protection beyond the locked container, anchored evaluator, and strict output gate.

## Consequences

- `print()` statements, exception tracebacks, and arbitrary file writes during a **Blind Run** can never reach the **External Agent**.
- **External Agent**s only see the **Public Workspace** and a minimal `debug` / `eval` submission interface, keeping them decoupled from private translation logic.
- Real-data-only crashes require inspecting private task logs by the **Project Owner** or **Internal Trusted Agent**, who may relay desensitized diagnostic hints.
