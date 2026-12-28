"""Split one project into a masked public side and a private side that can restore it."""

import fcntl
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import unicodedata
from contextlib import contextmanager
from itertools import permutations
from pathlib import Path

import store
from ingest import Rules, approved_text, regular, require, unique
from jobs import interrupted, valid_id

FIELDS = {"format", "batch", "phase", "source", "target", "rules", "pins", "history"}
# What a prepared migration may have left: new key, identity, stage, public.
RESUMABLE = {(True, False, True, False), (False, True, True, False), (False, True, False, True)}
NO_POLICY = b'{"map": {}, "allow": [], "publish": {}}\n'


def locate(text):
    """Return an absolute path whose existing parts are real folders, never links."""
    require(text and not any(unicodedata.category(char) == "Cc" for char in text))
    text.encode("utf-8")
    path = Path.cwd()
    parts = Path(text).parts
    for index, part in enumerate(parts, 1):
        path = path.parent if part == ".." else path / part
        if index < len(parts):
            require(stat.S_ISDIR(path.lstat().st_mode))
    require(not path.is_symlink())
    return path


def lineage(path):
    """Identify a path and every folder above it. Only the path itself may be absent."""
    found = []
    if not os.path.lexists(path):
        name = unicodedata.normalize("NFC", unicodedata.normalize("NFC", path.name).casefold())
        path = path.parent
        info = path.stat()
        found.append((info.st_dev, info.st_ino, name))
    for item in (path, *path.parents):
        info = item.stat()
        found.append((info.st_dev, info.st_ino))
    return found


def locate_apart(*texts):
    paths = [locate(text) for text in texts]
    for first, second in permutations([lineage(path) for path in paths], 2):
        require(first[0] not in second)
    return paths


@contextmanager
def locked(*folders):
    """Lock each distinct folder once, because two locks on one folder conflict."""
    opened = []
    try:
        for folder in folders:
            opened.append(os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
        distinct = {(os.fstat(fd).st_dev, os.fstat(fd).st_ino): fd for fd in opened}
        for _, fd in sorted(distinct.items()):
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        for fd in opened:
            os.close(fd)


def sync(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(path, data, mode=0o600):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), mode)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def place(draft, target):
    require(not os.path.lexists(target))
    draft.rename(target)
    sync(target.parent)


@contextmanager
def scratch(folder):
    """Make a new closed folder. On failure delete it, because this run made all of it."""
    folder.mkdir(mode=0o700)
    try:
        folder.chmod(0o700)  # Linux folders inherit a parent's setgid bit.
        yield folder
    except BaseException:
        for below, *_ in os.walk(folder):
            os.chmod(below, 0o700)
        shutil.rmtree(folder, ignore_errors=True)
        raise


@contextmanager
def drafted(target):
    """Fill a closed sibling of the target, then give it the target's name."""
    require(not os.path.lexists(target))
    with scratch(target.parent / f".paw-{secrets.token_hex(16)}") as draft:
        yield draft
        place(draft, target)


def encode(value):
    return json.dumps(value, ensure_ascii=False, indent=2).encode() + b"\n"


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def load(path):
    """Read a file that only its owner can access."""
    regular(path)
    require(not path.stat().st_mode & 0o077)
    return path.read_bytes()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def digest(value):
    return sha(json.dumps(value, sort_keys=True).encode())


def tree_digest(entries):
    keys = ("path", "kind", "mode", "size", "sha256")
    return digest([[entry.get(key) for key in keys] for entry in entries])


def file_digest(path):
    require(stat.S_ISREG(path.lstat().st_mode))
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def ruleset(policy):
    require(isinstance(policy, dict) and set(policy) == {"map", "allow", "publish"})
    return Rules({**policy, "extracts": []})


def approved(source, entries, policy):
    """Return the masked name, text and mode of every approved file, or refuse them all."""
    rules = ruleset(policy)
    files = {entry["path"]: entry for entry in entries if entry["kind"] == "file"}
    masks, folders = {}, {}
    for path, expected in policy["publish"].items():
        require(files[path]["sha256"] == expected)
        text = approved_text(source / path, expected)
        require(text is not None)
        name, clean = rules.redact(path), rules.redact(text)
        require(name and clean is not None)
        require(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*", name))
        masks[name] = clean.encode(), 0o755 if files[path]["mode"] & 0o100 else 0o644
        for folder in Path(name).parents:
            require(folders.setdefault(str(folder).casefold(), folder) == folder)
    names = {name.casefold() for name in masks}
    require(len(names) == len(policy["publish"]) and not names & folders.keys())
    return masks


def extend(history, terms, state):
    """Append one version whose digest covers the batch, the policy and every earlier version."""
    previous = history[-1]["digest"] if history else digest([state["batch"], state["rules"]])
    version = len(history) + 1
    return [*history, {"version": version, "terms": terms,
                       "digest": digest([previous, version, terms])}]


def load_state(folder):
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and not info.st_mode & 0o077)
    state = parse(load(folder / "state.json"))
    require(set(state) == FIELDS and state["format"] == 1)
    valid_id(state["batch"])
    require(sha(load(folder / "rules.json")) == state["rules"])
    history = []
    for item in state["history"]:
        history = extend(history, item["terms"], state)
    require(history == state["history"])
    return state


def save_state(folder, state):
    draft = folder / f"state.json.{secrets.token_hex(16)}"
    write(draft, encode(state))
    draft.replace(folder / "state.json")
    sync(folder)


def check_pins(folder, key, pins):
    require(sha(load(key)) == pins["identity"])
    require(file_digest(folder / "paw.json") == pins["marker"])
    require(file_digest(folder / "baseline/meta.age") == pins["meta"])


def load_active(public, private):
    state = load_state(private)
    require(state["phase"] == "active")
    check_pins(public, private / "identity", state["pins"])
    return state


def attempt(public, private, token):
    """Name the stage and the new key of one attempt."""
    return public.parent / f".paw-{valid_id(token)}", private / f"identity.{token}"


def pending(public, private):
    """Return the state of an interrupted migration, or None if both targets are free."""
    if not os.path.lexists(private):
        require(not os.path.lexists(public))
        return None
    state = load_state(private)
    if state["phase"] == "building":
        require(not os.path.lexists(public) and not os.path.lexists(private / "identity"))
        return state
    require(state["phase"] == "prepared")
    stage, key = attempt(public, private, state["pins"]["stage"])
    require(tuple(map(os.path.lexists, (key, private / "identity", stage, public))) in RESUMABLE)
    return state


def build(source, entries, masks, stage, key, batch):
    """Fill an empty stage, create its key, and return what binds them."""
    work = stage / "work"
    work.mkdir()
    for name, (data, mode) in masks.items():
        path = work / name
        path.parent.mkdir(parents=True, exist_ok=True)
        write(path, data, mode)
    for folder, *_ in os.walk(work):
        os.chmod(folder, 0o755)
        sync(folder)
    write(stage / "paw.json", encode({"format": 1, "batch": batch}), 0o644)
    meta = store.seal(source, entries, stage / "baseline", key)
    sync(stage)
    written = store.scan(work)
    require({entry["path"]: entry["sha256"] for entry in written if entry["kind"] == "file"}
            == {name: sha(data) for name, (data, _) in masks.items()})
    return {"identity": sha(load(key)), "marker": file_digest(stage / "paw.json"),
            "meta": meta, "work": tree_digest(written)}


def prove(folder, key, pins):
    """Check a whole stage, or a PUBLIC that nobody may have edited yet."""
    require(set(os.listdir(folder)) == {"work", "baseline", "paw.json"})
    check_pins(folder, key, pins)
    store.check(folder / "baseline", key, pins["meta"])
    require(tree_digest(store.scan(folder / "work")) == pins["work"])


def check_inputs(source, given, rules, private, state):
    """Refuse a source, policy or journal that changed since this run first read it."""
    require(tree_digest(store.scan(source)) == state["source"])
    require(all(load(path) == rules for path in given))
    require(load_state(private) == state)


def publish(public, private, state):
    """Move a proven key and stage into place, then activate the pair."""
    pins, identity = state["pins"], private / "identity"
    stage, key = attempt(public, private, pins["stage"])
    if os.path.lexists(key):
        place(key, identity)
    if os.path.lexists(stage):
        stage.chmod(0o755)
        place(stage, public)
    check_pins(public, identity, pins)
    save_state(private, {**state, "phase": "active"})


def migrate(source, public, private, policy=None, dry_run=False):
    given = [] if policy is None else [policy]
    source, public, private, *given = locate_apart(source, public, private, *given)
    require(source.is_dir())
    rules = load(given[0]) if given else NO_POLICY
    with locked(public.parent, private.parent):
        state = pending(public, private)
        entries = store.scan(source)
        masks = approved(source, entries, parse(rules))
        binding = {"source": tree_digest(entries), "target": sha(os.fsencode(public))}
        if state:
            require(binding.items() <= state.items())
            require(parse(load(private / "rules.json")) == parse(rules))
        kinds = [entry["kind"] for entry in entries]
        sealed, excluded = kinds.count("file"), kinds.count("excluded")
        summary = f"OK sealed={sealed} masked={len(masks)} excluded={excluded}"
        if dry_run:
            return summary
        if not state:
            state = {"format": 1, "batch": secrets.token_hex(16), "phase": "building", **binding,
                     "rules": sha(rules), "pins": {}, "history": []}
            with drafted(private) as draft:
                write(draft / "rules.json", rules)
                save_state(draft, state)
        if state["phase"] == "building":
            token = secrets.token_hex(16)
            stage, key = attempt(public, private, token)
            with scratch(stage):
                pins = build(source, entries, masks, stage, key, state["batch"])
                prove(stage, key, pins)
                check_inputs(source, given, rules, private, state)
            state = {**state, "phase": "prepared", "pins": {**pins, "stage": token}}
            save_state(private, state)
        else:
            stage, key = attempt(public, private, state["pins"]["stage"])
            prove(stage if os.path.lexists(stage) else public,
                  key if os.path.lexists(key) else private / "identity", state["pins"])
            check_inputs(source, given, rules, private, state)
        publish(public, private, state)
        return summary


def verify(public, private):
    public, private = locate_apart(public, private)
    state = load_active(public, private)
    store.check(public / "baseline", private / "identity", state["pins"]["meta"])


def restore(public, private, output):
    signal.signal(signal.SIGTERM, interrupted)
    public, private, output = locate_apart(public, private, output)
    state = load_active(public, private)
    with locked(output.parent), drafted(output) as draft:
        store.check(public / "baseline", private / "identity", state["pins"]["meta"], draft)


def extend_map(public, private, map):
    public, private, addition = locate_apart(public, private, map)
    terms = parse(load(addition))
    require(isinstance(terms, dict) and terms)
    with locked(private.parent):
        state = load_active(public, private)
        policy = parse(load(private / "rules.json"))
        known = policy["map"]
        for item in state["history"]:
            known = {**known, **item["terms"]}
        require(not known.keys() & terms.keys())
        ruleset({**policy, "map": {**known, **terms}})
        save_state(private, {**state, "history": extend(state["history"], terms, state)})
