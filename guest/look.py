"""Unpacks a download and works out what in it could run. This happens inside the machine, as the ordinary user, because the download is hostile until shown otherwise.

Prints one JSON object: notes ("odd": worth a warning by itself, "part": something here can't be checked, "note"), doors (every way to start something in it) and needs (Python packages)."""
import ast, bz2, gzip, json, lzma, os, re, stat, struct, sys, tarfile, zipfile, zlib
sys.path.insert(0, "/usr/lib/airlock")
import habits

FILES, ROOM = 100000, 900 << 20
PICTURES = (b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"II*\0", b"MM\0*", b"\0\0\1\0", b"8BPS")
MEDIA = (b"ID3", b"\xff\xfb", b"\xff\xf3", b"\xff\xf2", b"OggS", b"fLaC", b"\x1a\x45\xdf\xa3", b"\0\1\0\0\0", b"OTTO", b"wOFF", b"wOF2", b"SQLite format 3")
DOCUMENT = r"pdf|docx?|xlsx?|pptx?|odt|ods|txt|csv|jpe?g|png|gif|webp|mp[34]|wav|mkv|mov"
WINDOWS = r"\.(exe|msi|bat|cmd|ps1|vbs|vbe|scr|lnk|hta|com|dll|reg|wsf|appx|msix)$"
FOREIGN = {"js": "JavaScript", "mjs": "JavaScript", "ts": "TypeScript", "rb": "Ruby", "php": "PHP", "jar": "Java", "class": "Java", "lua": "Lua"}
SOURCE = {"c": "C", "cc": "C++", "cpp": "C++", "rs": "Rust", "go": "Go", "java": "Java", "cs": "C#", "swift": "Swift", "kt": "Kotlin", "zig": "Zig", "hs": "Haskell"}
ASIDE = re.compile(r"(^|/)(tests?([-_]\w+)*|testing|docs?|examples?|samples?|vendor|node_modules|third_party|extras?|contrib|scripts/ci|\.\w[\w-]*)/", re.I)          # things nobody starts to use the tool
FIRST = ("install", "setup", "bootstrap", "configure", "build", "run", "start", "main", "app", "cli", "manage", "server", "__main__")
notes, doors, needs, foreign, source = [], [], [], set(), set()


def note(level, text):
    if [level, text] not in notes: notes.append([level, text])


def head(path, n=4096):
    try:
        with open(path, "rb") as f: return f.read(n)
    except OSError: return b""


def inside(root, name):
    """Where a packed file would land, or None if it tries to land outside."""
    p = os.path.normpath(os.path.join(root, name)); return p if p == root or p.startswith(root + "/") else None


# ---- unpacking ----

class Full(Exception): pass


def copy(src, dst, left):
    while piece := src.read(1 << 20):
        left[0] -= len(piece)
        if left[0] < 0: raise Full
        dst.write(piece)


def unpack(path, to, left, count):
    """True if it was an archive."""
    b = head(path, 600); low = path.lower()
    def place(name, directory=False):
        count[0] -= 1
        if count[0] < 0: raise Full
        p = inside(to, name)
        if not p or name.startswith("/"): note("odd", f"tries to put a file outside its own folder: {name}"); return None
        os.makedirs(p if directory else os.path.dirname(p), exist_ok=True); return p
    if b.startswith(b"PK\3\4"):
        with zipfile.ZipFile(path) as z:
            for i in z.infolist():
                p = place(i.filename, i.is_dir())
                if not p or i.is_dir(): continue
                if stat.S_ISLNK(i.external_attr >> 16): link(p, z.read(i).decode(errors="replace"), to); continue
                if i.flag_bits & 1: note("part", "locked with a password, so nobody can look inside without it"); return True
                with z.open(i) as src, open(p, "wb") as dst: copy(src, dst, left)
                os.chmod(p, 0o755 if i.external_attr >> 16 & 0o111 else 0o644)
        return True
    if b[257:262] == b"ustar" or re.search(r"\.(tar(\.\w+)?|tgz|tbz2?|txz)$", low) and tarfile.is_tarfile(path):
        with tarfile.open(path) as t:
            for i in t:
                p = place(i.name, i.isdir())
                if not p or i.isdir(): continue
                if i.issym(): link(p, i.linkname, to)
                elif i.isfile():
                    with t.extractfile(i) as src, open(p, "wb") as dst: copy(src, dst, left)
                    os.chmod(p, 0o755 if i.mode & 0o111 else 0o644)
        return True
    for magic, opened in ((b"\x1f\x8b", gzip.open), (b"BZh", bz2.open), (b"\xfd7zXZ", lzma.open)):
        if b.startswith(magic):
            with opened(path) as src:
                p = place(re.sub(r"\.(gz|bz2|xz)$", "", os.path.basename(path)) or "file")
                with open(p, "wb") as dst: copy(src, dst, left)
            if tarfile.is_tarfile(p): unpack(p, to, left, count); os.unlink(p)
            return True
    return False


def link(p, target, root):
    if not inside(root, os.path.join(os.path.dirname(p), target)) or target.startswith("/"): note("note" if ASIDE.search(os.path.relpath(p, root)) else "odd", f"holds a link that points out of its own folder: {os.path.basename(p)} -> {target}")
    elif not os.path.lexists(p): os.symlink(target, p)


# ---- what a file is ----

def elf(b):
    """'program', 'library', or 'other' for one this machine can't start."""
    if len(b) < 64 or b[4] != 2 or b[5] != 1: return "other"
    kind, cpu = struct.unpack_from("<HH", b, 16)
    if cpu != 62: return "other"
    at, size, n = struct.unpack_from("<Q", b, 32)[0], *struct.unpack_from("<HH", b, 54)
    starts = any(struct.unpack_from("<I", b, at + k * size)[0] == 3 for k in range(n) if at + k * size + 4 <= len(b))          # it names a loader
    return "program" if kind == 2 or kind == 3 and starts else "library" if kind in (1, 3) else "other"


def text(b): return b"\0" not in b and sum(c < 9 or 13 < c < 32 and c != 27 for c in b) <= len(b) // 100


def pdf(path):
    """A document should only be read. Look for the parts that make it act, also where they are packed or spelled with codes."""
    with open(path, "rb") as f: b = f.read(64 << 20)
    plain = re.sub(rb"stream\r?\n.*?endstream", b"", b, flags=re.S)
    for m in re.finditer(rb"/ObjStm\b.*?stream\r?\n(.*?)endstream", b, re.S):
        try: plain += zlib.decompressobj().decompress(m[1], 8 << 20)
        except zlib.error: pass
    plain = re.sub(rb"#([0-9a-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), plain)
    if re.search(rb"/Launch\b", plain): note("odd", "the PDF starts a program when it's opened")
    if re.search(rb"/JavaScript\b|/JS\b", plain): note("odd", "the PDF carries a script")
    if re.search(rb"/EmbeddedFiles?\b", plain): note("note", "the PDF has another file inside it")


def door(name, argv, cwd, rank): doors.append({"name": name, "argv": argv, "cwd": cwd, "main": not rank[0], "rank": rank})


def one(path, root, single):
    """Sort one file: a way to start something, something to warn about, or nothing."""
    rel, base = os.path.relpath(path, root), os.path.basename(path); low, ext = base.lower(), os.path.splitext(base)[1].lower().lstrip("."); b = head(path); deep = rel.count("/")
    aside = bool(ASIDE.search(rel)); stem = os.path.splitext(low)[0]
    rank = (aside, FIRST.index(stem) if stem in FIRST and not deep else 50, deep, rel); cwd = root
    runs = b.startswith(b"#!") or b.startswith(b"\x7fELF") and elf(b) != "library" or b.startswith(b"MZ") and len(b) > 64
    if re.search("[\u202a-\u202e\u2066-\u2069]", base): note("odd", f"the name has hidden characters that make it look like something else: {base!r}")
    if runs and re.fullmatch(DOCUMENT, ext) and (single or ext not in ("txt", "csv") or not b.startswith(b"#!")): note("odd", f"{rel} says it's a .{ext}, but it's a program")
    elif (runs or ext in ("sh", "py", "pl", "desktop", "js") or re.search(WINDOWS, low)) and re.search(rf"\.({DOCUMENT})\.\w+$", low): note("odd", f"{rel} is a program, named to look like a document")
    if re.search(r"(^|/)\.git/hooks/[^.]+$", rel): note("odd", f"comes with a git hook, which runs by itself when you use git in the folder: {rel}")
    if re.search(r"(^|/)\.git/config$", rel) and re.search(rb"(?i)fsmonitor\s*=\s*(?!true|false)\S|sshcommand|\bpager\s*=|textconv|hookspath", b): note("odd", "its git settings run a command by themselves when you use git in the folder")
    if re.search(r"(^|/)\.vscode/tasks\.json$", rel) and b"folderOpen" in b: note("odd", "runs a command as soon as you open the folder in an editor")
    if base == ".envrc": note("note", "has an .envrc, which direnv runs when you enter the folder")
    if not aside and (ext in ("sh", "bash", "py", "pl", "run", "desktop", "json") or low == "makefile" or b.startswith(b"#!")):
        if re.search(rb"(curl|wget)\s[^\n;]*[^\\|\n;]\|\s*(sudo\s+(-\w+\s+)*)?(ba|z|da)?sh\b|\b(ba|z)?sh\b[^\n;]*(<\(|\$\(|`)\s*(curl|wget)\b|\bexec\s*\([^\n]*(urlopen|requests\.get)", re.sub(rb"(?m)^\s*(#|echo\b|printf\b|fmt_).*$", b"", head(path, 1 << 20))): note("part", f"{rel} downloads another program and starts it. That one never came, so nobody has seen it")
    if b.startswith(b"MZ") or re.search(WINDOWS, low): aside or foreign.add("Windows"); return
    if b.startswith(b"\x7fELF"):
        kind = elf(b)
        if kind == "other" and not aside: foreign.add("another kind of processor")
        if kind == "program": os.chmod(path, 0o755); door(rel, [path], cwd, rank)
    elif ext == "py" or re.match(rb"#!.*python", b):
        if not os.path.exists(os.path.join(os.path.dirname(path), "__init__.py")): door(rel, ["python3", path] + (["install", "--user"] if base == "setup.py" else []), cwd, rank if rank[1] < 50 or b"__main__" in open(path, "rb").read() or single else (True, *rank[1:]))
    elif re.match(rb"#!.*\b(perl)\b", b) or ext == "pl": door(rel, ["perl", path], cwd, rank)
    elif re.match(rb"#!\S*(/| )(ba|da|z|k)?sh\b", b) or ext in ("sh", "bash", "run") and text(b): door(rel, ["bash", path], cwd, rank)
    elif m := re.match(rb"#!\s*/\S*?([\w.+-]+)(?:\s+(?:-\S+\s+)*([\w.+-]+))?", b):
        what = (m[2] if m[1] == b"env" and m[2] else m[1]).decode()
        if not aside: foreign.add({"node": "JavaScript", "ruby": "Ruby", "php": "PHP"}.get(what, what))
    elif ext == "desktop":
        m = re.search(rb"(?m)^Exec=(.+)$", b)
        if m and (single or re.search(rb"\b(sh|curl|wget|python3?|perl|base64)\b", m[1])): door(rel, ["bash", "-c", re.sub(r"%[a-zA-Z]", "", m[1].decode(errors="replace"))], cwd, rank)
    elif low in ("makefile", "gnumakefile") and not deep: door(rel, ["make", "-f", path], cwd, (aside, 4, deep, rel))
    elif low == "package.json" and not aside:
        try: scripts = json.loads(open(path, "rb").read())["scripts"]
        except (ValueError, KeyError, TypeError, RecursionError): scripts = {}
        for k in ("preinstall", "install", "postinstall", "prepare"):
            if isinstance(scripts, dict) and isinstance(scripts.get(k), str): door(f"{rel} ({k})", ["bash", "-c", scripts[k]], os.path.dirname(path), (aside, 1, deep, rel))
    elif b.startswith(b"%PDF") or ext == "pdf":
        pdf(path)
        if os.path.exists("/usr/bin/mupdf"): door(rel, ["mupdf", path], cwd, (aside, 60, deep, rel))
    elif ext in ("html", "htm", "svg", "xhtml", "mht", "mhtml"):
        if single and re.search(rb"(?i)<script|\bon(load|error|click)\s*=|http-equiv\s*=\s*.?refresh|javascript:|type\s*=\s*.?password", open(path, "rb").read(16 << 20)): note("part", "a web page with scripts, which only do something in a browser")
    elif b.startswith(b"PK\3\4") and re.search(r"\.(do[ct][xm]?|xl[sta][xmb]?|p[po][tsa][xm]?|od[tsp])$", low):
        try:
            with zipfile.ZipFile(path) as z:
                if any("vbaProject" in n or n.startswith("Basic/") for n in z.namelist()): note("odd", f"{rel} carries macros, which can run when you open it")
        except (zipfile.BadZipFile, OSError): note("part", f"{rel} is damaged")
    elif b.startswith(b"\xd0\xcf\x11\xe0"):
        if b"V\0B\0A\0" in open(path, "rb").read(64 << 20): note("odd", f"{rel} carries macros, which can run when you open it")
    elif ext in FOREIGN: aside or foreign.add(FOREIGN[ext])
    elif ext in SOURCE: aside or source.add(SOURCE[ext])
    elif single and not (b.startswith(PICTURES + MEDIA) or b[:4] == b"RIFF" or b[4:8] == b"ftyp" or ext == "epub" or text(b)): note("part", "a kind of file this machine can't open")


def packages(root):
    """Python packages it says it needs, by name. Anything that isn't a plain name, like a link, is left out."""
    found = []
    def add(line):
        m = re.match(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[\w ,.-]*\])?\s*((?:[=<>!~]=?=?\s*[\w.*]+\s*,?\s*)*)(?:;.*|#.*)?$", str(line))
        if m and m[1].lower() not in ("python", "pip") and len(found) < 60: found.append(re.sub(r"[\s]", "", m[1] + m[2]).rstrip(","))
        elif re.search(r"://|^\s*-", str(line)): note("note", f"asks for a package from somewhere else: {str(line).strip()[:120]}")
    for d, dirs, fs in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", "node_modules", "tests", "docs")] if d.count("/") - root.count("/") < 2 else []
        for f in fs:
            p = os.path.join(d, f)
            if f == "requirements.txt":
                for line in open(p, errors="replace").read(1 << 16).splitlines(): line.strip() and not line.strip().startswith("#") and add(line)
            elif f == "pyproject.toml":
                import tomllib
                try: t = tomllib.loads(open(p, errors="replace").read()); [add(x) for x in t.get("project", {}).get("dependencies", [])]; [add(x) for x in t.get("tool", {}).get("poetry", {}).get("dependencies", {})]
                except (ValueError, AttributeError, TypeError, RecursionError): pass
            elif f == "setup.py":
                found.append("setuptools<81")
                try:
                    for n in ast.walk(ast.parse(open(p, errors="replace").read())):
                        if isinstance(n, ast.keyword) and n.arg == "install_requires" and isinstance(n.value, ast.List): [add(e.value) for e in n.value.elts if isinstance(e, ast.Constant)]
                except (SyntaxError, ValueError, RecursionError): pass
    return list(dict.fromkeys(found))


def marks(root, room=8 << 20):
    """The fingerprint of everything in here together, to know the next version by. Licences and lists of versions say nothing about whose program it is."""
    out, names = {}, []
    for d, dirs, fs in os.walk(root):
        dirs.sort()
        for f in sorted(fs):
            p = os.path.join(d, f); names.append(os.path.relpath(p, root))
            if room <= 0 or re.search(r"(?i)^(licen[cs]e|copying|notice|authors|code_of_conduct)|\.lock$|-lock\.", f) or os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > 2 << 20 and len(fs) > 1: continue
            b = head(p, 8 << 20); room -= len(b); out.update(habits.marks(b))
    return habits.fewest(out or habits.marks("\n".join(names).encode()))


def main(path, out="/work/files"):
    os.makedirs(out); left, count, name = [ROOM], [FILES], os.path.basename(path); b = head(path); low = name.lower(); packed = False
    office = b.startswith(b"PK") and re.search(r"\.(do[ct][xm]?|xl[sta][xmb]?|p[po][tsa][xm]?|od[tsp]|epub|jar|apk|xpi|whl)$", low)
    try:
        if low.endswith(".whl") or not office: packed = unpack(path, out, left, count)
        if packed:                                       # and what's packed inside it, once
            for d, _, fs in list(os.walk(out)):
                for f in fs:
                    p = os.path.join(d, f)
                    if re.search(r"\.(zip|tar|tgz|tar\.\w+)$", f.lower()) and not os.path.islink(p): unpack(p, p + ".unpacked", left, count)
    except Full: note("part", "unpacks to far more than fits in here"); packed = True
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, zlib.error, lzma.LZMAError, RuntimeError, NotImplementedError, ValueError) as e: note("part", f"couldn't be unpacked ({type(e).__name__})"); packed = True
    if not packed:
        if re.match(rb"7z\xbc\xaf|Rar!|\xed\xab\xee\xdb|!<arch>\ndebian", b) or low.endswith((".jar", ".apk", ".iso", ".dmg", ".img", ".flatpakref", ".snap", ".whl")): note("part", "a kind of package this machine can't open")
        else: os.rename(path, os.path.join(out, name)); one(os.path.join(out, name), out, True)
        root, files = out, 1
    else:
        os.path.exists(path) and os.unlink(path); inner = os.listdir(out); root = os.path.join(out, inner[0]) if len(inner) == 1 and os.path.isdir(os.path.join(out, inner[0])) else out; files = 0
        for d, dirs, fs in os.walk(root):
            for f in fs:
                p = os.path.join(d, f); files += 1
                if not os.path.islink(p) and os.path.isfile(p): one(p, root, False)
            if "__init__.py" in fs and not os.path.exists(os.path.join(os.path.dirname(d), "__init__.py")):
                pkg, rel = os.path.basename(d), os.path.relpath(d, root); aside = bool(ASIDE.search(rel + "/"))
                if pkg.isidentifier():
                    walk = f"import importlib, pkgutil, sys; sys.path.insert(0, '.'); import {pkg}\nfor m in pkgutil.walk_packages({pkg}.__path__, '{pkg}.', lambda n: None):\n    if m.name.endswith('__main__'): continue\n    try: importlib.import_module(m.name)\n    except ModuleNotFoundError as e: print(f'wanted: {{e}}')\n    except BaseException as e: print(type(e).__name__, m.name)\n"
                    door(f"import {pkg}", ["python3", "-c", walk], os.path.dirname(d), (aside, 48, rel.count("/"), rel))
                    if "__main__.py" in fs: door(f"python3 -m {pkg}", ["python3", "-m", pkg], os.path.dirname(d), (aside, 47, rel.count("/"), rel))
        needs.extend(packages(root))
    doors.sort(key=lambda d: d.pop("rank"))
    main = [d for d in doors if d["main"] and "package.json (" not in d["name"]]; at = lambda *names: any(os.path.exists(os.path.join(root, n)) for n in names); web = at("package.json") and bool(foreign & {"JavaScript", "TypeScript"}) and not needs and not any("import " in d["name"] for d in main)
    if foreign: note("part" if web or not main else "note", f"has programs this machine can't run ({', '.join(sorted(foreign))})")
    own = {re.sub(r"\.py$", "", x) for d, dirs, fs in os.walk(root) if d.count("/") - root.count("/") < 4 for x in [*dirs, *(f for f in fs if f.endswith(".py"))]}
    if source and (not main or at("Cargo.toml", "go.mod", "pom.xml", "build.gradle", "CMakeLists.txt")): note("part", f"source code that has to be built first ({', '.join(sorted(source))})")
    print(json.dumps({"root": root, "files": files, "packed": packed, "notes": notes, "doors": doors, "needs": needs, "own": sorted(own), "marks": list(marks(root).items())}))


if __name__ == "__main__": main(sys.argv[1])
