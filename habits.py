"""What a program usually does. Each run teaches a little, so when an update starts to do something new, it stands out.

It only ever adds a warning. A finding that's bad stays bad however often it has been seen, and a run with one is never learned."""
import hashlib, json, os, re, time
from pathlib import Path

HOME = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "airlock"
SAY = {"to": "sent something to {}", "look": "looked up {}", "open": "read {}", "seek": "looked for {}", "make": "created {}", "change": "changed {}", "delete": "deleted {}", "run": "ran {}"}


def mask(path):
    """A path without the parts that are made up on every run."""
    return re.sub(r"[0-9a-fA-F]{8,}|\d+", "#", re.sub(r"(?<=[/._-])(tmp)[\w-]{4,}", r"\1#", path))


def traits(r):
    """Everything a run did, as short facts that can be compared, and how much it sent to each place."""
    out, sent = {("look", n) for n in r["names"]} | {("open", p) for p in r["opened"]} | {("delete", mask(p)) for p in r["deleted"]}, {}
    out |= {("make" if c["new"] else "change", mask(p)) for p, c in r["changed"].items()} | {("run" if k == "exec" else "seek", mask(p)) for k, p in r["events"] if k == "exec" or re.search(r"^/home/user/\.", p)}
    for x in r["sent"]: out.add(("to", x["to"])); sent[x["to"]] = sent.get(x["to"], 0) + x["bytes"]
    return out, sent


class Habits:
    """One program, told apart by what was typed to start it. Its contents may change, that's the point."""

    def __init__(self, *command):
        self.file = HOME / (hashlib.sha256("\0".join(command).encode()).hexdigest()[:16] + ".json")
        try: d = json.loads(self.file.read_text()); self.runs, self.seen, self.most = d["runs"], {tuple(k): n for *k, n in d["seen"]}, d["most"]
        except (OSError, ValueError, KeyError, TypeError): self.runs, self.seen, self.most = 0, {}, {}

    def surprise(self):
        """How likely it is that an ordinary run brings something new: the share of runs that did so last (Good and Turing's estimate). A program that's different every time can't surprise anyone."""
        return min(1, sum(n == 1 for n in self.seen.values()) / self.runs) if self.runs > 1 else 1

    def new(self, r):
        """(level, sentence) for what it never did before."""
        if not self.runs: return []
        now, sent = traits(r); level = "warn" if self.runs > 1 and self.surprise() < .5 else "note"; times = f"{self.runs} earlier run" + "s" * (self.runs > 1)
        fresh = sorted(t for t in now - self.seen.keys() if not (t[0] == "look" and any(k == "to" and v.rpartition(":")[0] == t[1] for k, v in now - self.seen.keys())))      # one line per place is enough
        out = [(level, f"new, not in its {times}: {SAY[k].format(v)}") for k, v in fresh[:12]]
        return out + [(level, f"new, not in its {times}: sent {n} bytes to {to}, it was never more than {self.most[to]}") for to, n in sent.items() if to in self.most and n > 4 * self.most[to] + 1000]

    def learn(self, r):
        now, sent = traits(r); self.runs += 1
        for t in now: self.seen[t] = self.seen.get(t, 0) + 1
        for to, n in sent.items(): self.most[to] = max(n, self.most.get(to, 0))
        if len(self.seen) > 5000: self.seen = dict(sorted(self.seen.items(), key=lambda x: -x[1])[:4000])
        self.file.parent.mkdir(parents=True, exist_ok=True); new = self.file.with_suffix(f".{os.getpid()}"); new.write_text(json.dumps({"runs": self.runs, "when": time.strftime("%Y-%m-%d"), "seen": [[*k, n] for k, n in self.seen.items()], "most": self.most})); new.replace(self.file)
