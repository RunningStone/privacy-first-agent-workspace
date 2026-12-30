# In-Place Public Git Edit Re-verification and Cached Forward-Mapped Data View

Daily **External Agent** code edits inside the **Public Workspace** Git repository are validated in place via read-only **Edit Re-verification** (checking leak scanners, structural invariants, and synthetic smoke tests to issue a new private revision binding), rather than forcing a full rebuild from the **Source Project** on every commit. During a **Blind Run**, audited **Public Workspace** code runs unchanged against a lazily cached, read-only **Mapped Data View** keyed by `(dataset_rev, map_rev)` and bind-mounted into the container, instead of reverse-rewriting edited multi-file Python code back to real identifiers or copying multi-gigabyte datasets into RAM `tmpfs`.

## Considered Options

- **Rebuilding a brand-new Public directory from Source after every External Agent edit**: Rejected because it breaks normal Git collaboration flow and requires manual patch backporting before every evaluation run; full rebuilds are reserved for **Masking Rules** or **Authority Map** updates.
- **Reverse-rewriting edited Public multi-file code to match raw dataset labels at run time**: Rejected because reverse AST rewriting across arbitrary agent-edited multi-file code is fragile around dynamic keys, string formatting, and config references, and risks silent mis-mapping.
- **Streaming real datasets into container `tmpfs` memory on every run**: Rejected because real ML datasets routinely exceed container RAM limits.

## Consequences

- The **Public Workspace** functions as an ordinary Git repository without banning ancestor `.git` directories, while full rebuilds and rollbacks always target a fresh directory and never overwrite active edits.
- Real datasets of arbitrary size are translated forward once per `(dataset_rev, map_rev)` pair and mounted read-only into GPU containers, while evaluation outputs naturally use public mapped labels ready for the **Disclosure Gate**.
