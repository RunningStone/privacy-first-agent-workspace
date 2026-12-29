# Privacy-first agent workspace

`paw` splits a project into two folders. PUBLIC holds an editable masked copy of the files that you
approve, and an encrypted copy of every retained file. Some folders, such as `.git`, are not retained.
PRIVATE holds the key and the list of masked terms. You can restore the retained files only with both
folders.

`paw` does not anonymize anything by itself. It replaces only the terms that you list, in the files that
you approve.

## Requirements

- Linux or macOS
- Python 3.11 or later, with no extra packages
- `age` and `age-keygen` 1.4.0 on `PATH`, in a folder given by its absolute path. `register-candidate` and
  `verify-candidate` do not need them.

## Install

1. Download `age` 1.4.0 for your system from its
   [release page](https://github.com/FiloSottile/age/releases/tag/v1.4.0), check it, and unpack it
   into a folder of your own. This example is for Linux on x86-64:

   ```sh
   file=age-v1.4.0-linux-amd64.tar.gz
   curl -fLO "https://github.com/FiloSottile/age/releases/download/v1.4.0/$file"
   echo "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd  $file" | sha256sum -c - &&
     mkdir -p "$HOME/.local/opt/age-1.4.0" &&
     tar -xzf "$file" --strip-components=1 -C "$HOME/.local/opt/age-1.4.0"
   export PATH="$HOME/.local/opt/age-1.4.0:$PATH"
   ```

   On macOS, use `shasum -a 256 -c -` instead of `sha256sum -c -`. Use the digest of your archive:

   | Archive | SHA-256 |
   |---|---|
   | `age-v1.4.0-linux-amd64.tar.gz` | `63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd` |
   | `age-v1.4.0-linux-arm64.tar.gz` | `2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436` |
   | `age-v1.4.0-darwin-amd64.tar.gz` | `1e85787809b37cd1917f67029f47f47ee9c9940545beb1f60e08ee5feac3fade` |
   | `age-v1.4.0-darwin-arm64.tar.gz` | `4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876` |

   The `age` project also publishes [Sigsum proofs](https://github.com/FiloSottile/age/blob/v1.4.0/SIGSUM.md)
   for these archives.

2. Build `paw.pyz` from the release tag:

   ```sh
   git clone --branch v2.1.0 --depth 1 https://github.com/RunningStone/privacy-first-agent-workspace.git
   cd privacy-first-agent-workspace
   python3 -IS -m zipapp app -o paw.pyz -p '/usr/bin/env -S python3 -IS'
   ```

3. Check the version and the requirements:

   ```sh
   python3 -IS paw.pyz --version
   python3 -IS paw.pyz doctor
   ```

   `doctor` prints `python`, `age` and `age-keygen`, each with `OK`, `MISSING` or `UNSUPPORTED`.
   It exits with an error unless all three are `OK`.

## Split a project

Stop every program that uses the project before you start. The parent folders may be writable by other
users, but only if you trust those users and nobody else changes the folders while `paw` runs.

This example makes a small project and runs in the folder that holds `paw.pyz`.

1. Make a project:

   ```sh
   mkdir -p "demo/my project"
   printf 'Orchid = 7\nprint(Orchid)\n' > "demo/my project/Orchid.py"
   printf 'Not approved\n' > "demo/my project/notes.txt"
   ```

2. Write a policy that only you can read:

   ```sh
   (umask 077 && cat > demo/policy.json) <<'END'
   {
     "map": {"Orchid": "X001"},
     "allow": ["py", "print", "7"],
     "publish": {"Orchid.py": "ebd58513490da435612adce76d551cbf81c66a097f78b48bae20bbeb4f630c6f"}
   }
   END
   ```

3. Check the result without writing anything:

   ```sh
   python3 -IS paw.pyz migrate --source "demo/my project" --public demo/open --private demo/closed \
     --policy demo/policy.json --dry-run
   ```

   This prints `OK sealed=2 masked=1 excluded=0`. `sealed` counts the retained files, `masked` counts
   the approved files, and `excluded` counts the files and folders that are not retained.

4. Run the same command without `--dry-run`.

5. Run the masked program, which prints `7`:

   ```sh
   python3 demo/open/work/X001.py
   ```

You can now edit `demo/open/work`. Later commands never change it.

PUBLIC and PRIVATE must not exist yet, but their parent folders must. No path may be a link, pass
through a link, or lie inside another one.

### Write a policy

Without `--policy`, every retained file is encrypted and nothing is approved. A policy has exactly three fields:

- `map` gives each sensitive term an alias. A term starts with a letter and contains letters, digits,
  `_` and single spaces. An alias is `X` and at least three digits, and each alias is used once. The
  longest matching term wins.
- `allow` lists every other word of ASCII letters and digits that approved files and their paths
  may contain.
- `publish` lists each approved file by its path in SOURCE, with the lowercase SHA-256 of its content.

An approved file must be UTF-8 text of at most 4 MiB that does not contain an alias yet. After masking,
its text must be ASCII, and its TeX commands must be unchanged. Each part of its path must start with
an ASCII letter, a digit or `_`, and continue with those characters, `-` or `.`. If any approved file
breaks a rule, the whole migration is refused.

## Share the masked files

Read each masked file before you share it, and share only the files in `work` that you selected and
reviewed. A term that is not in `map` stays visible if `allow` contains its words.

A program or coding agent that runs with your account can read PRIVATE and SOURCE, whatever its working
directory is. To keep them from an agent, run it as another user or in a sandbox that cannot reach
them, or store PRIVATE and SOURCE on another machine.

## Back up and restore

Keep the two folders in separate places, and back up both. Without PRIVATE, nobody can open the
encrypted files, including you.

| Folder | Content |
|---|---|
| PUBLIC | `work` (masked files), `baseline` (encrypted files), `paw.json` (a random identifier) |
| PRIVATE | `identity` (the key), `rules.json` (the policy), `state.json` (the binding and added terms) |

Check a pair, then restore the retained files into a new folder:

```sh
python3 -IS paw.pyz verify --public demo/open --private demo/closed
python3 -IS paw.pyz restore --public demo/open --private demo/closed --output demo/restored
```

Both folders may have moved since the migration. PRIVATE and its files must stay closed to other users.

`restore` recovers the content and permissions that the retained files had at the migration. It does not
read `work`, so it does not include your edits or turn aliases back into terms. Back up `work` too.

The `restore` command is not the `restore` operation of `grant`. That operation belongs to an `import`
workspace and returns the one term behind an alias.

## Add terms

Write the new terms to a file that only you can read, then add them:

```sh
(umask 077 && echo '{"Rose": "X002"}' > demo/map.json)
python3 -IS paw.pyz extend-map --public demo/open --private demo/closed --map demo/map.json
```

Terms and aliases that exist already cannot be changed or used again. `state.json` lists the added
terms under `history`. The command does not change any file in PUBLIC, so mask new text yourself.

## If a command fails

Every failure prints `DENIED` and exits with an error, without a reason that could reveal content.

If `migrate` stopped before it printed `OK`, run `verify` on the pair first:

- **`verify` prints `OK`.** The migration is finished, and only its last message was lost. Do not run
  `migrate` again. Keep PUBLIC, with your masked files in `work`, and PRIVATE as they are.
- **`verify` prints `DENIED`.** Run the same `migrate` command again. It finishes if SOURCE, the policy
  and the path of PUBLIC are the same. Until it prints `OK`, do not edit or delete anything in PUBLIC or
  PRIVATE, or any `.paw-` folder beside them.
- **SOURCE or the policy has changed.** The interrupted pair cannot use the change. Choose new PUBLIC and
  PRIVATE paths.

`migrate` always refuses a pair that is finished. It never overwrites or deletes a folder or a key that
an earlier run left.

### Leftovers

A command that is killed can leave these items, and `paw` does not delete them later:

| Item | Content |
|---|---|
| `.paw-` and 32 characters, beside PUBLIC | Encrypted files and approved masked files |
| `.paw-` and 32 characters, beside PRIVATE | The policy, with its original terms |
| `.paw-` and 32 characters, beside the restore output | **Original files that are not encrypted** |
| `identity.` and 32 characters, in PRIVATE | A key. A failed `migrate` can leave it too |
| `state.json.` and 32 characters, in PRIVATE | A copy of the binding and the added terms |

After a killed `restore`, look for its leftover at once, because it can expose original files. Do not
share, sync or back up that folder.

Delete leftovers one at a time, never with a wildcard. First make sure that no `paw` command is running
and that `verify` prints `OK` for the pair. Then open the item and check that it matches the table. Never
delete `identity`, `rules.json` or `state.json`.

## Limits

- Keep SOURCE. Items named `.git`, `.hg`, `.svn`, `.venv`, `__pycache__`, `.pytest_cache` or
  `node_modules` are not retained at any level. They are not encrypted and cannot be restored.
- Links, hard links, special files, setuid files, control characters in names, and names that differ
  only by case or Unicode form are refused.
- Setgid files and folders are refused. On Linux, a folder made inside a setgid folder is setgid too, so
  a project in a shared group folder can be refused.
- A virtual environment is left out only if its name is exactly `.venv`. One with another name, such as
  `venv`, usually contains links, so `migrate` refuses the project. Take it out of SOURCE first.
- Each file or folder name must be at most 255 bytes in UTF-8, and each path inside SOURCE must be
  shorter than 1024 bytes.
- Extended attributes, access control lists and times are not restored.
- The number of encrypted files and their approximate sizes are visible in PUBLIC.
- `paw` does not protect against another program that changes the folders while it runs, or against
  power loss.
- The file system must support locks on the parent folders. Some network file systems do not.

## Register a daily candidate

`register-candidate` stores one reviewed work package as a version that never changes. It copies the masked
files into PUBLIC, and the control files, your approval and a receipt into PRIVATE. It does not review, run
or activate anything. You decide what the approval contains.

PUBLIC and PRIVATE must be two existing project folders that belong to you and that nobody else can write
to. They can be a finished pair from `migrate` or two ordinary folders. An unfinished migration, a
`baseline` folder and the folders of `cold/preserve.py` are refused.

This example runs in the folder that holds `paw.pyz` and makes a folder named `day`.

1. Make two projects and a small package. If `day` exists already, `mkdir` fails and nothing is written. In
   that case, stop and start again in another folder with a copy of `paw.pyz`:

   ```sh
   (umask 077 && mkdir day && mkdir day/open day/closed day/work day/control &&
     printf 'total = 3\nprint(total)\n' > day/work/total.py &&
     printf 'Reviewed total.py for r1\n' > day/control/review.txt)
   ```

2. Review every file. Then write an approval that lists the size in bytes and the SHA-256 of each one. For
   your own files, `wc -c < FILE` prints the size and `sha256sum FILE` prints the digest. On macOS, use
   `shasum -a 256 FILE`.

   ```sh
   (umask 077 && set -C && cat > day/approval-r1.json) <<'END'
   {
     "format": 1, "candidate": "r1", "control_version": "c1",
     "work": {"total.py": {"size": 23,
       "sha256": "cff4d2fe47a89d71c6a1df492943733b2cf5e952e08d286b3b6363c1f663ed1c"}},
     "control": {"review.txt": {"size": 25,
       "sha256": "eb3feba5ce771081a08d966cab34c3a95268f9e571ef0f2b2232fce239396a8c"}}
   }
   END
   ```

   `set -C` makes the shell refuse to overwrite an approval that exists already.

3. Register the package, then verify it. Each command prints `OK`:

   ```sh
   python3 -IS paw.pyz register-candidate --public day/open --private day/closed --candidate r1 \
     --work day/work --control day/control --approval day/approval-r1.json
   python3 -IS paw.pyz verify-candidate --public day/open --private day/closed --candidate r1
   ```

4. Print the digest of `day/closed/daily-candidates/r1/receipt.json` and keep it somewhere outside PRIVATE.

| Folder | Content of `daily-candidates/r1` |
|---|---|
| PUBLIC | `work` (the approved files) |
| PRIVATE | `control` (the control files), `approval.json` (your approval), `receipt.json` (the version and the digest of the approval) |

`verify-candidate` reads only these two folders, so you can move the projects or delete the package. Keep
the permissions when you copy a project. In PRIVATE, `daily-candidates` and everything in it must stay
closed to other users.

### Change a candidate or go back

Never edit files inside `daily-candidates`. Edit a separate copy, review it again, and register it as a new
version with a new approval. This example writes the changed package to new folders:

```sh
(umask 077 && set -C && mkdir day/work-r2 && mkdir day/control-r2 &&
  printf 'total = 4\nprint(total)\n' > day/work-r2/total.py &&
  printf 'Reviewed total.py for r2\n' > day/control-r2/review.txt &&
  cat > day/approval-r2.json) <<'END'
{
  "format": 1, "candidate": "r2", "control_version": "c2",
  "work": {"total.py": {"size": 23,
    "sha256": "17ba7394c0fb34eee885f128989dc708133f1a3fb1ab01f35541fe5bccae6557"}},
  "control": {"review.txt": {"size": 25,
    "sha256": "7226bd4fab7e39622d85fd0a79b1eb5f87dc58d212b6fdd91eb222c0e4d95052"}}
}
END
python3 -IS paw.pyz register-candidate --public day/open --private day/closed --candidate r2 \
  --work day/work-r2 --control day/control-r2 --approval day/approval-r2.json
```

To go back, verify the earlier version and copy its files to a new folder. If `day/work-r1` exists already,
`mkdir` fails and nothing is copied. Your edits in `day/work-r2` stay as they are:

```sh
python3 -IS paw.pyz verify-candidate --public day/open --private day/closed --candidate r1 &&
  (umask 077 && mkdir day/work-r1 && cp -R day/open/daily-candidates/r1/work/. day/work-r1/)
```

### What a package may contain

- `candidate` and `control_version` have 1 to 64 lowercase letters, digits and hyphens, and do not start
  with a hyphen. `control_version` is your own label for the reviewed control files.
- Both folders contain at least one file, only UTF-8 text without NUL, and no empty folders. Each file and
  the approval can have at most 4 MiB. All work files together can have 16 MiB, and all control files 4 MiB.
- Work files end in `.py`, `.md`, `.txt`, `.csv` or `.jsonl`, or have no dot in their name.
- In the work folder, no file or folder name may start with a dot or be `control`, `private`, `identity`,
  `rules.json`, `map.json`, `state.json`, `approval.json` or `receipt.json`. Names that start with
  `identity.` are refused too. Letter case makes no difference.
- A work file is refused if it contains an `age` secret key, a private PEM key or 64 hexadecimal digits in
  a row. It is also refused if it, or a line of a `.jsonl` file, is a JSON object with the key `map`,
  `identity`, `control_version` or `approval_sha256`. A work file and a control file with the same content
  are refused.
- Folders such as `.git` and `__pycache__` are refused, not skipped. The rules for links, names and special
  files under [Limits](#limits) apply too.
- The control folder, its files and the approval must be closed to other users. Nobody else may be able to
  write to the work folder.
- The two projects, the two package folders and the approval must not lie inside one another.

These checks find only known control files. They cannot tell whether other text is sensitive.

### If registration fails

Run `verify-candidate` first. If it prints `OK`, the version is registered, and only the last message was
lost. If it prints `DENIED`, correct the cause. If `daily-candidates` already holds a folder for this
version in either project, keep that folder and use a new version with a new approval.

A command that fails or is killed can also leave its own draft in `daily-candidates`. Its name is `.paw-`
and 32 characters. `paw` never uses, changes or deletes it later.

`verify-candidate` trusts PRIVATE. The receipt shows that a version matches its approval, not who approved
it. If someone replaces the whole version in both projects, only the receipt digest that you kept shows it.

## Preserve a whole tree

`cold/preserve.py` keeps a complete folder as one encrypted archive for offline storage. It masks nothing
and leaves nothing out, so the archive includes `.git`, caches and links. The script is not part of
`paw.pyz`. Run it from a clone of this repository.

It needs Linux, Python 3.12, GNU tar 1.35, and `age` and `age-keygen` 1.4.0. Every folder on `PATH` must be
an absolute path. You must own every item in SOURCE, and no program may use SOURCE while the script runs.
Before you start, check that SOURCE contains no bind mounts. The script refuses other file systems, but it
cannot detect a bind mount from the same file system.

1. Record what SOURCE holds now. If you have several folders, freeze all of them before you seal any:

   ```sh
   python3 -IS cold/preserve.py freeze --source "demo/my project" --private demo/key
   ```

2. Encrypt SOURCE. PUBLIC appears only after the archive decrypts to the frozen content:

   ```sh
   python3 -IS cold/preserve.py seal --source "demo/my project" --public demo/cold --private demo/key
   ```

3. Check the pair at any later time. This step does not need SOURCE, and both folders may have moved.
   PRIVATE and its files must still belong to you and stay closed to other users:

   ```sh
   python3 -IS cold/preserve.py verify --public demo/cold --private demo/key
   ```

To check that SOURCE is still what you froze, run `compare` with `--source` and `--private`. Every command
prints only `OK` or `DENIED`. No command changes SOURCE, and no command overwrites or deletes anything.

| Folder | Content |
|---|---|
| PUBLIC | `tree.tar.age` (the encrypted archive, which includes all names) |
| PRIVATE | `identity` (the key), `freeze.json` (the frozen digests and the number of items), `seal.json` (the digests of the key and of the encrypted archive) |

Keep PUBLIC and PRIVATE in separate places, and back up both. Store the backup of PRIVATE privately and
apart from PUBLIC. Without `identity`, nobody can open the archive, including you.

The archive also opens with standard tools. In Bash, this command prints the `archive_sha256` value of
`freeze.json`:

```sh
(set -o pipefail; age -d -i demo/key/identity demo/cold/tree.tar.age | sha256sum)
```

The digest counts only if the command succeeds. Without `pipefail`, a failed decryption can still print a
digest and exit without an error. `verify` is the authoritative check, because it also checks the key and
the encrypted archive.

Replace `sha256sum` with `tar -tv` to list the archive. The list shows the original names, so do not print
it in a shared log. An extracted copy has the original links and setuid bits.

The script runs this command with SOURCE as its working directory. The output goes directly to `age`, so
nothing is written inside SOURCE and no unencrypted archive is stored:

```sh
LC_ALL=C tar -c --format=posix --sort=name --numeric-owner --one-file-system --acls --xattrs \
  '--xattrs-include=*' --atime-preserve=system \
  '--pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime' -f - .
```

The archive keeps content, names, link text, permissions, owner and group numbers, modification and change
times, and the extended attributes and access control lists that your account can read. It does not keep
access times, creation times or the layout of sparse files. The script refuses files with more than one hard
link, sockets, pipes, devices, unreadable items, and other file systems mounted inside SOURCE.

If `seal` stopped before it printed `OK`, run `verify` first. If `verify` prints `OK`, the pair is finished.
Otherwise, keep the old folders and try again:

1. Run `freeze` with a new PRIVATE path.
2. Run `compare` with the old PRIVATE path. If it prints `DENIED`, stop, because SOURCE is no longer what
   you froze first.
3. Run `seal` with the new PRIVATE path and a PUBLIC path that does not exist.

A stopped `seal` can leave a key in the old PRIVATE folder, and an encrypted folder beside PUBLIC whose name
is `.cold-` and 32 characters.

## Other commands

`import`, `grant`, `run` and `recover` work as before. Run `python3 -IS paw.pyz COMMAND --help` for
their arguments. A new `paw.pyz` has a new SHA-256. Keep the old file while an approval still names its
digest in `tool_sha256`, and give the new file another name or folder.
