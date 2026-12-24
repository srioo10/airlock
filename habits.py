"""What a program usually does. Each run teaches a little, so when an update starts to do something new, it stands out.

It only ever adds a warning. A finding that's bad stays bad however often it has been seen, and a run with one is never learned."""
import hashlib, json, os, re, time
from pathlib import Path

HOME = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "airlock"
SAY = {"to": "sent something to {}", "look": "looked up {}", "open": "read {}", "seek": "looked for {}", "make": "created {}", "change": "changed {}", "delete": "deleted {}", "run": "ran {}"}


def mask(path):
    """A path without the parts that are made up on every run."""
    return re.sub(r"[0-9a-fA-F]{8,}|\d+", "#", re.sub(r"(?<=[/._-])(tmp)[\w-]{4,}", r"\1#", path))


def program(name):
    """A file's name without version numbers and the (1) a browser adds to a second copy."""
    return mask(re.sub(r" ?\(\d+\)(?=\.|$)", "", name))


# ---- is this the program I know, or another one with the same name? ----

short = lambda text: hashlib.sha256(text.encode()).hexdigest()[:16]


def marks(data, most=1000):
    """A fingerprint that survives an update: {hash of a line: its length} for the lines that say something. A program has its texts instead of lines. Of a long file it keeps the
    smallest hashes, so two files keep the same ones wherever they agree."""
    out = {}; every = set(re.findall(rb"[ -~]{8,}", data[:64 << 20]) if b"\0" in data[:4096] else data[:8 << 20].splitlines())
    for line in every:
        line = re.sub(rb"[0-9a-fA-F]{8,}|\d+", b"#", b" ".join(line.split()))
        if len(line) >= 12 and not line.startswith((b"#", b"//", b"*", b";")): out[int.from_bytes(hashlib.blake2b(line, digest_size=6).digest(), "big")] = min(len(line), 200)
    if not out: out = {int.from_bytes(hashlib.blake2b(line, digest_size=6).digest(), "big"): 1 for line in every}          # a very short script
    return fewest(out, most)


def fewest(m, most=1000): return dict(sorted(m.items())[:most])


def alike(a, b, most=1000):
    """How much of the smaller one is also in the other, from 0 to 1, by length of text."""
    top = min(max(m) if len(m) == most else 1 << 48 for m in (a, b)) if a and b else 0; a, b = ({k: v for k, v in m.items() if k <= top} for m in (a, b)); least = min(sum(a.values()), sum(b.values()))
    return sum(a[k] for k in a.keys() & b.keys()) / least if least else 0


def project(path):
    """The project a file or folder belongs to and its place in there, as a hash, when git knows both: the same in every clone."""
    path = Path(path).resolve()
    for top in (path, *path.parents):
        try:
            g = top / ".git"
            if g.is_file(): g = top / g.read_text().partition(":")[2].strip()
            if not (g / "index").is_file(): continue
            rel = path.relative_to(top).as_posix(); common = g / (g / "commondir").read_text().strip() if (g / "commondir").is_file() else g
            url = re.search(r'\[remote "origin"\][^\[]*?\burl\s*=\s*(\S+)', (common / "config").read_text(errors="replace"))
            if not url or rel != "." and rel.encode() + (b"/" if path.is_dir() else b"\0") not in (g / "index").read_bytes(): return None          # a home folder can be a repository too, and a download in it isn't part of that
            return short(re.sub(r"^\w+://|^[^/@]*@|\.git/?$", "", re.sub(r"(?<=//)[^/@]*@", "", url[1])).replace(":", "/").lower() + "\0" + rel)
        except (OSError, ValueError): return None
    return None


def origin(data=b"", path=None, seen=None):
    """What tells this program from others with the same name: its contents, its project, and where it is."""
    go = re.search(rb"\bpath\t([\w./~-]+/[\w./~-]+)\n(?:mod|dep|build)\t", data) if data[:4] == b"\x7fELF" else None          # Go programs all share most of their text, but carry their own address
    return {"marks": seen if seen is not None else {} if go else marks(data), "go": go and short(go[1].decode()), "project": project(path) if path else None, "place": short(str(Path(path).resolve())) if path else None}


def same(a, b):
    """How sure it is that these are two versions of one program, 0 if they aren't. Measured on 53 versions of 20 real install scripts: unrelated ones share up to 0.56."""
    if a["project"] and a["project"] == b["project"]: return 2
    if a["go"] or b["go"]: return int(a["go"] == b["go"])
    much = alike(a["marks"], b["marks"]); return much if much >= (.3 if a["place"] and a["place"] == b["place"] else .6) else 0


def traits(r):
    """Everything a run did, as short facts that can be compared, and how much it sent to each place."""
    out, sent = {("look", n) for n in r["names"]} | {("open", p) for p in r["opened"]} | {("delete", mask(p)) for p in r["deleted"]}, {}
    out |= {("make" if c["new"] else "change", mask(p)) for p, c in r["changed"].items()} | {("run" if k == "exec" else "seek", mask(p)) for k, p in r["events"] if k == "exec" or re.search(r"^/home/user/\.", p)}
    for x in r["sent"]: out.add(("to", x["to"])); sent[x["to"]] = sent.get(x["to"], 0) + x["bytes"]
    return out, sent


class Habits:
    """One program, told apart by what was typed to start it and, for a file, by its origin(). Its contents may change, that's the point, but not all at once."""

    def __init__(self, *command, of=None):
        key = short("\0".join(command)); self.of, self.runs, self.seen, self.most, self.others = of, 0, {}, {}, 0; best = 0
        self.file = HOME / (f"{key}-{short(repr(of))[:8]}.json" if of else f"{key}.json")
        for f in HOME.glob(f"{key}-*.json") if of else [self.file]:
            try: d = json.loads(f.read_text()); was = of and {**d["of"], "marks": dict(d["of"]["marks"])}; sure = same(of, was) if of else 1; runs, seen, most = d["runs"], {tuple(k): n for *k, n in d["seen"]}, d["most"]
            except (OSError, ValueError, KeyError, TypeError): continue
            if sure > best: best, self.file, self.runs, self.seen, self.most = sure, f, runs, seen, most
            elif of and not sure and of["place"] and of["place"] == was["place"]: self.others = runs

    def surprise(self):
        """How likely it is that an ordinary run brings something new: the share of runs that did so last (Good and Turing's estimate). A program that's different every time can't surprise anyone."""
        return min(1, sum(n == 1 for n in self.seen.values()) / self.runs) if self.runs > 1 else 1

    def new(self, r):
        """(level, sentence) for what it never did before."""
        if not self.runs: return [("note", f"nearly nothing in this file is the same as in the one that was here before and ran {self.others} time{'s' * (self.others > 1)}, so it starts without a memory")] if self.others else []
        now, sent = traits(r); level = "warn" if self.runs > 1 and self.surprise() < .5 else "note"; times = f"{self.runs} earlier run" + "s" * (self.runs > 1)
        fresh = sorted(t for t in now - self.seen.keys() if not (t[0] == "look" and any(k == "to" and v.rpartition(":")[0] == t[1] for k, v in now - self.seen.keys())))      # one line per place is enough
        out = [(level, f"new, not in its {times}: {SAY[k].format(v)}") for k, v in fresh[:12]]
        return out + [(level, f"new, not in its {times}: sent {n} bytes to {to}, it was never more than {self.most[to]}") for to, n in sent.items() if to in self.most and n > 4 * self.most[to] + 1000]

    def learn(self, r):
        now, sent = traits(r); self.runs += 1
        for t in now: self.seen[t] = self.seen.get(t, 0) + 1
        for to, n in sent.items(): self.most[to] = max(n, self.most.get(to, 0))
        if len(self.seen) > 5000: self.seen = dict(sorted(self.seen.items(), key=lambda x: -x[1])[:4000])
        self.file.parent.mkdir(parents=True, exist_ok=True); new = self.file.with_suffix(f".{os.getpid()}"); new.write_text(json.dumps({"runs": self.runs, "when": time.strftime("%Y-%m-%d"), **({"of": {**self.of, "marks": list(self.of["marks"].items())}} if self.of else {}), "seen": [[*k, n] for k, n in self.seen.items()], "most": self.most})); new.replace(self.file)
