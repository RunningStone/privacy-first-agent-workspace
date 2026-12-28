import hashlib
import json
import os
import re
import shutil
import stat
from pathlib import Path


def require(condition):
    if not condition:
        raise ValueError


def unique(pairs):
    result = dict(pairs)
    require(len(result) == len(pairs))
    return result


def read_json(path):
    regular(path)
    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def write_json(path, value):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(value, stream, ensure_ascii=False, indent=2)
        stream.write("\n")


def regular(path):
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == os.geteuid() and not info.st_mode & 0o022)


def private(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o700)


def check_root(root):
    require(root.is_absolute() and root == root.resolve(strict=True))
    require(root.stat().st_uid == os.geteuid() and not root.stat().st_mode & 0o022)
    for parent in (root, *root.parents):
        info = parent.stat()
        require(info.st_uid in {0, os.geteuid()})
        require(not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX)
        require(not os.path.lexists(parent / ".git"))
    private(root / "control")


def snapshot(source, target):
    target.mkdir(mode=0o700)
    for item in sorted(source.iterdir()):
        if item.name.casefold() in {".git", ".hg", ".svn"}:
            continue
        info = item.lstat()
        dest = target / item.name
        if stat.S_ISDIR(info.st_mode):
            require(info.st_uid == os.geteuid() and not info.st_mode & 0o022)
            snapshot(item, dest)
        else:
            regular(item)
            with item.open("rb") as src, dest.open("xb") as dst:
                shutil.copyfileobj(src, dst)


class Rules:
    def __init__(self, config):
        require(set(config) == {"map", "allow", "publish", "extracts"})
        self.mapping = config["map"]
        self.allow = set(config["allow"])
        aliases = set(self.mapping.values())
        require(isinstance(config["allow"], list) and isinstance(config["publish"], dict)
                and isinstance(config["extracts"], list))
        require(all(re.fullmatch(r"[A-Za-z0-9]+", w) for w in self.allow))
        require(all(re.fullmatch(r"X[0-9]{3,}", x) for x in aliases))
        require(len(aliases) == len(self.mapping) and not self.allow & aliases)
        require(all(re.fullmatch(r"[^\W\d_]\w*(?: \w+)*", k) and k not in self.allow
                    for k in self.mapping))
        require(not any(k in a for k in self.mapping for a in aliases))
        self.allow.update(aliases)
        self.aliases = aliases
        keys = sorted(self.mapping, key=len, reverse=True)
        self.pattern = re.compile("|".join(map(re.escape, keys)) or r"(?!)")

    def redact(self, text):
        if any(alias in text for alias in self.aliases):
            return None
        clean = self.pattern.sub(lambda m: self.mapping[m[0]], text)
        if re.findall(r"\\[A-Za-z]+", clean) != re.findall(r"\\[A-Za-z]+", text):
            return None
        if self.pattern.search(clean) or re.search(r"[^\t\n\r -~]", clean):
            return None
        if not set(re.findall(r"[a-zA-Z0-9]+", clean)) <= self.allow:
            return None
        return clean


def approved_text(path, digest):
    if path.stat().st_size > 4 * 1024 * 1024:
        return None
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != digest:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def emit(folder, name, text, names):
    for part in (Path(name), *Path(name).parents):
        key = str(part).casefold()
        require(names.setdefault(key, part) == part)
    dest = folder / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    with dest.open("xb") as stream:
        stream.write(text.encode("utf-8"))


def ingest(root):
    check_root(root)
    for name in ("source", "papers"):
        private(root / name)
    require(all(not os.path.lexists(root / name)
                for name in ("vault", "library", "daily", "gates")))
    config = read_json(root / "control/policy.json")
    rules = Rules(config)
    vault, library = root / "vault", root / "library"
    vault.mkdir(mode=0o700)
    original = vault / "original"
    snapshot(root / "source", original)
    snapshot(root / "papers", library)
    write_json(vault / "policy.json", config)
    (vault / "tasks").mkdir()
    stage = vault / "stage"
    stage.mkdir()
    queue, names = {}, {}

    def hold(kind, name):
        queue[f"q{len(queue) + 1:04}"] = [kind, name]

    for item in sorted(original.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(original).as_posix()
        name = rules.redact(rel)
        raw = approved_text(item, config["publish"].get(rel)) if name else None
        clean = rules.redact(raw) if raw is not None else None
        if clean is None or not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*"
                                             r"(/[A-Za-z0-9_][A-Za-z0-9_.-]*)*", name):
            hold("source", rel)
        else:
            emit(stage, "work/" + name, clean, names)

    papers = {p.relative_to(library).as_posix(): p for p in library.rglob("*") if p.is_file()}
    reviewed = set()
    for index, spec in enumerate(config["extracts"], 1):
        require(set(spec) == {"kind", "file", "line", "sha256"})
        kind, name, line = spec["kind"], spec["file"], spec["line"]
        require(kind in ("algorithm", "formula") and type(line) is int and line > 0)
        paper = approved_text(papers[name], spec["sha256"])
        reviewed.add(name)
        lines = paper.splitlines(keepends=True) if paper else []
        clean = rules.redact(lines[line - 1]) if line <= len(lines) else None
        if not clean:
            hold("paper", [name, line])
        else:
            emit(stage, f"notes/{kind}-{index:04}.md", clean, names)
    for name in sorted(papers.keys() - reviewed):
        hold("paper", name)
    write_json(vault / "queue.json", queue)
    write_json(stage / "pending.json", list(queue))
    for p in stage.rglob("*"):
        p.chmod(0o755 if p.is_dir() else 0o644)
    stage.chmod(0o755)
    gates = root / "gates"
    gates.mkdir()
    gates.chmod(0o711)
    stage.rename(root / "daily")
