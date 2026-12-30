# Thin OSS Glue Layer With Optional LLM Assistance

PAW is built as a thin Python orchestration layer stitching together proven open-source libraries—`LibCST`, `ast-grep-py`, `pyahocorasick`, `gitleaks`, `Pydantic v2`, `polyfactory`, and `Podman`/`bwrap`—while keeping its **Deterministic Core** completely free of mandatory LLM dependencies. Optional AI assistance is delivered in two decoupled forms: an **Internal Trusted Agent** skill interface and a user-configurable `paw[ai]` extension powered by `PydanticAI` that defaults to local model endpoints and produces draft-only outputs requiring confirmation.

## Considered Options

- **Monolithic custom masking/anonymization engine or single third-party anonymizer (e.g., `Multi Anonymizer`)**: Rejected because single-purpose anonymizers lack Python CST refactoring, HTML/TeX preservation, and JSONL support while imposing brittle runtime constraints (such as Python ≥3.14).
- **Strict zero-LLM system everywhere**: Rejected because drafting **Everyday Taxonomy** mappings, rewriting project goals, summarizing private crash logs, and interpreting real results benefit greatly from an optional trusted local model or internal agent, provided deterministic pipelines remain the sole execution authority.
- **Embedded NLP PII engine (`Presidio`) in the mandatory core**: Rejected because PAW primarily needs exact 1:1 deterministic mapping of custom research terms rather than statistical natural-language PII detection; `Presidio` remains an optional plugin slot only.

## Consequences

- Core builds, checks, decodes, and blind runs are 100% reproducible and usable with zero LLM configuration.
- `Pydantic v2` serves simultaneously as the contract layer, the `polyfactory` synthetic data driver, the **Disclosure Gate** validator, and the native output schema for optional `PydanticAI` tasks.
- Any `paw[ai]` draft must pass explicit confirmation before entering deterministic execution, and remote LLM endpoints are blocked unless explicitly enabled.
