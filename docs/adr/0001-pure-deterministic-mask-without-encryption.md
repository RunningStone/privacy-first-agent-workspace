# Pure Deterministic Mask Without Encryption

PAW protects sensitive research projects through deterministic one-way masking and operating-system folder permissions rather than cryptographic encryption or key management. The **Source Project** stays read-only in place, and **External Agent** access to the **Private Control Store**, **Raw Data Store**, and **Private Literature** is blocked strictly by OS user/group permissions or OS-native filesystem sandboxing.

## Considered Options

- **Ciphertext archive baseline (e.g., `age` encryption + key vault)**: Rejected because key lifecycle management, decryption tooling, and encrypted baselines add heavy operational friction without improving runtime isolation against an agent that only needs folder-level exclusion.
- **Encrypted FUSE virtual filesystem**: Rejected due to mount-privilege complexity across macOS and Linux GPU servers.

## Consequences

- PAW removes all encryption, key-generation, and ciphertext-restore flows from its core scope.
- Security guarantees for **External Agent** isolation depend on actual OS account separation or explicit read-denying sandboxes rather than filename conventions alone.
