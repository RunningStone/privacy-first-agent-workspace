# Exact Preserved Rates and Full Everyday Taxonomy With Append-Only Authority Map

PAW publishes the complete **Everyday Taxonomy** topology (total classes, fine-grained classes, depth, and all parent-child edges) alongside exact decimal **Preserved Rate** values (overall and per-class accuracy, precision, recall, F1) while strictly stripping all **Dataset Fact** fields (real samples, totals, per-class `support`, confusion counts, sources, and distributions). The **Authority Map** is strictly append-only and bijective: published mappings are immutable and deprecated terms are tombstoned rather than reassigned, enabling a privileged deterministic **Reverse Decode** command at any point in project history.

## Considered Options

- **Hiding class counts or rounding/noising performance rates**: Rejected because external agents need accurate per-class performance signals and true class hierarchy structure to diagnose real modeling bottlenecks.
- **Mutable mappings or per-build regenerated aliases**: Rejected because changing published public identifiers breaks historical checkpoints, invalidates prior **Build Receipt** bindings, and makes **Reverse Decode** ambiguous across revisions.

## Consequences

- Exact decimal rates carry an inherent mathematical bound on denominator ranges, which is accepted as an explicit trade-off in exchange for high-signal external optimization while keeping `support` and raw counts strictly hidden.
- Every structured report transformation must explicitly classify numeric columns so unknown numbers fail closed to a private review queue rather than leaking **Dataset Fact** values.
