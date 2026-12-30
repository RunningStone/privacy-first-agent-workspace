# Privacy-First Agent Workspace (PAW)

PAW separates sensitive research projects and private datasets from external coding agents through deterministic masking, folder-level access isolation, and blinded real-data evaluation.

## Actors & Trust Roles

**Project Owner**:
The human authority who holds access to the **Source Project**, **Private Control Store**, and **Raw Data Store**, approves **Masking Rules**, and authorizes escalated actions or non-standard disclosures.
_Avoid_: Operator, admin, user

**Internal Trusted Agent**:
An AI assistant operating inside the **Project Owner**'s trust boundary with permission to read private zones, draft mappings or desensitized text, inspect private failure logs, and run **Reverse Decode** to interpret real results.
_Avoid_: Helper bot, local LLM, backend agent

**External Agent**:
A restricted AI coding collaborator whose entire visible world is the **Public Workspace** and the public job-submission interface, with zero read access to private zones or raw datasets.
_Avoid_: Worker, guest agent, untrusted client

**Deterministic Core**:
The zero-LLM execution layer that performs reproducible masking, leak scanning, synthetic generation, blind execution orchestration, and strict output gating under **Project Owner** authority.
_Avoid_: Trusted daemon, mask engine, privacy service

## Zones & Artifacts

**Source Project**:
The original unmasked engineering tree containing real domain terminology, goals, and code; it remains strictly read-only throughout masking and verification.
_Avoid_: Original repo, legacy project, upstream source

**Public Workspace**:
A self-contained, Git-editable desensitized project tree mirroring the **Source Project** structure, holding public documentation or public literature, **Everyday Taxonomy**, **Preserved Rate** tables, and **Synthetic Sample** sets for **External Agent** collaboration.
_Avoid_: Daily workspace, opened view, candidate tree

**Private Control Store**:
A lightweight access-restricted directory accessible only to the **Project Owner** and **Internal Trusted Agent**, holding the **Authority Map**, **Masking Rules**, **Private Literature**, **Build Receipt** history, **Anchored Evaluator** definitions, and execution policies—never a full duplicate of the project or large datasets.
_Avoid_: Vault, closed store, secret repo

**Raw Data Store**:
An access-restricted storage zone holding real unmasked datasets; untouched during workspace builds and consumed read-only solely through a **Mapped Data View** during a **Blind Run**.
_Avoid_: Data vault, original data, private samples

**Private Literature**:
Domain papers, notes, or references that reveal the true research problem, dataset, or background; stored inside private folders and excluded from the **Public Workspace**.
_Avoid_: Literature library, paper mirror

**Authority Map**:
The single append-only bijective correspondence between real sensitive terms or class identifiers and their public replacements, shared across code, paths, documentation, taxonomies, and evaluation results.
_Avoid_: Alias cache, synonym table, rename history

**Masking Rules**:
The explicit closed-world disposition specification declaring how every file, section, metric column, and identifier in a **Source Project** is transformed, synthesized, excluded, or kept private.
_Avoid_: Policy file, redact config

**Everyday Taxonomy**:
A public classification hierarchy strictly isomorphic to the real domain taxonomy—preserving total class counts, fine-grained counts, depth, and every parent-child edge—with names, definitions, and examples mapped to ordinary everyday objects.
_Avoid_: Fake labels, dummy classes, fruit taxonomy

**Synthetic Sample**:
A schema-isomorphic fabricated record generated from public types and an independent seed for development and **Debug Run** execution, with no one-to-one correspondence to any real record.
_Avoid_: Anonymized sample, masked real row, dummy real data

**Preserved Rate**:
A dimensionless aggregate or per-class evaluation ratio (such as accuracy, precision, recall, or F1) whose exact decimal value is kept unchanged between real evaluations and the **Public Workspace**.
_Avoid_: Raw metric, experiment number

**Dataset Fact**:
Any count, sample size, per-class support, confusion-matrix cell count, data provenance, or empirical distribution that reveals properties of real records and must be stripped before public exposure.
_Avoid_: Metadata, auxiliary metric

## Verification & Execution

**Build Receipt**:
A private traceability record binding a published **Public Workspace** revision to its **Source Project** manifest, **Authority Map** revision, and verification outcomes without leaking source digests publicly.
_Avoid_: Approval receipt, build log

**Edit Re-verification**:
A read-only compliance check on an **External Agent**-modified **Public Workspace** commit against its parent **Build Receipt**, leak scanners, and structural invariants, issuing a new private revision binding without overwriting the working tree.
_Avoid_: Candidate registration, rebuild check

**Debug Run**:
An unrestricted execution mode running **Public Workspace** code against **Synthetic Sample** pools with full stdout, stderr, and traceback visibility so an **External Agent** can iterate and troubleshoot freely.
_Avoid_: Smoke run, local test

**Blind Run**:
An isolated, network-disabled execution mode running **Public Workspace** code against a **Mapped Data View** with all stdout, stderr, and raw artifacts hidden from the **External Agent**, returning only coarse failure status or validated **Preserved Rate** outputs.
_Avoid_: Private job, secure train

**Mapped Data View**:
A lazily cached, read-only projection of a **Raw Data Store** dataset whose real labels and mapped keys have been forward-translated through a fixed **Authority Map** revision so audited **Public Workspace** code executes without reverse code rewriting.
_Avoid_: Restored dataset, staged input

**Anchored Evaluator**:
An immutable, version-locked scoring program held outside the **External Agent**'s editable workspace that computes official **Preserved Rate** metrics from a **Blind Run**'s predictions or artifacts against ground truth.
_Avoid_: Scoring script, eval helper

**Disclosure Gate**:
The automated strict-schema boundary that inspects **Blind Run** outputs, allowing only whitelisted public mapped labels paired with bounded-precision **Preserved Rate** values while rejecting extra fields, free text, secrets, or **Dataset Fact** entries.
_Avoid_: Airlock, output filter, manual release

**Reverse Decode**:
A privileged deterministic translation run by the **Project Owner** or **Internal Trusted Agent** using the **Authority Map** to convert **Public Workspace** reports, metrics, or diffs back into real domain terminology for interpretation.
_Avoid_: Restore, decrypt, unmask
