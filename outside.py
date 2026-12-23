"""Read the guest's process list from the host, straight out of guest RAM.

The report from inside the machine is only as honest as the guest kernel. This walks the kernel's own task
list from outside, so a process that hides from /proc still shows up. It needs the guest to run the same
kernel as the host (the default), because that is where the type information comes from.
"""
import hashlib, json, os, struct
from pathlib import Path

BTF, KTEXT = "/sys/kernel/btf/vmlinux", 0xffffffff80000000
DIRECT = [(0xffff888000000000, 0xffffc87fffffffff), (0xff11000000000000, 0xff90ffffffffffff)]   # 4 and 5 level paging, no KASLR


def struct_offsets(name, want, path=BTF):
    """Byte offsets of the named members, looking inside anonymous structs and unions."""
    with open(path, "rb") as f: b = f.read()
    magic, _, _, hlen, toff, tlen, soff, _ = struct.unpack_from("<HBBIIIII", b)
    if magic != 0xEB9F: raise ValueError("not BTF")
    s = lambda o: b[hlen + soff + o:b.index(b"\0", hlen + soff + o)].decode()
    extra = {1: 4, 3: 12, 14: 4, 17: 4}                              # int, array, var, decl_tag
    each = {4: 12, 5: 12, 6: 8, 13: 8, 15: 12, 19: 12}               # struct, union, enum, func_proto, datasec, enum64
    pos, at, end, root = [0], hlen + toff, hlen + toff + tlen, None
    while at < end:
        n, info, _ = struct.unpack_from("<III", b, at); kind, vlen = info >> 24 & 31, info & 0xffff
        pos.append(at)
        if kind == 4 and root is None and s(n) == name: root = len(pos) - 1
        at += 12 + extra.get(kind, 0) + each.get(kind, 0) * vlen
    found = {}
    def walk(i, base):
        _, info, _ = struct.unpack_from("<III", b, pos[i])
        for k in range(info & 0xffff):
            n, t, off = struct.unpack_from("<III", b, pos[i] + 12 + 12 * k)
            off = base + (off & 0xffffff if info >> 31 else off) // 8
            if s(n) in want: found.setdefault(s(n), off)
            elif not s(n) and struct.unpack_from("<I", b, pos[t] + 4)[0] >> 24 & 31 in (4, 5): walk(t, off)
    walk(root, 0)
    return found


def layout():
    """Where the interesting members of a process sit. Reading the kernel's type information takes a tenth of a second, so it's kept next to the build."""
    me = os.uname(); at = Path(__file__).resolve().parent / f"build/layout-{hashlib.sha256((me.release + me.version).encode()).hexdigest()[:12]}.json"
    try: return json.loads(at.read_text())
    except (OSError, ValueError): pass
    found = {"task": struct_offsets("task_struct", {"tasks", "tgid", "real_parent", "cred", "comm"}), "cred": struct_offsets("cred", {"uid", "euid"})}
    try: new = at.with_suffix(f".{os.getpid()}"); new.write_text(json.dumps(found)); new.replace(at)
    except OSError: pass
    return found


def symbol(name):
    for p in (f"/boot/System.map-{os.uname().release}", f"/lib/modules/{os.uname().release}/System.map"):
        try:
            with open(p) as f:
                for line in f:
                    if line.endswith(f" {name}\n"): return int(line.split()[0], 16)
        except OSError: pass
    raise LookupError(name)


class Guest:
    def __init__(self, shared_file, init_task=0, write=False):
        self.init_task = init_task
        with open(shared_file, "rb") as f: self.base, self.size, self.pid = struct.unpack("<QQI", f.read(20))
        self.mem = open(f"/proc/{self.pid}/mem", "r+b" if write else "rb", buffering=0)

    def read(self, va, n):
        if va >= KTEXT: pa = va - KTEXT
        else:
            for lo, hi in DIRECT:
                if lo <= va <= hi: pa = va - lo; break
            else: raise ValueError(f"unmapped guest address {va:#x}")
        if pa + n > self.size: raise ValueError("outside guest RAM")
        self.mem.seek(self.base + pa); return self.mem.read(n)

    def page(self, number):
        if type(number) is not int or not 0 <= number < self.size >> 12: raise ValueError("outside guest RAM")
        self.mem.seek(self.base + (number << 12)); return self.mem.read(4096)

    def fill(self, runs, data):
        """Put data into pages the guest set aside for it, given as [first, how many]."""
        at = 0
        for first, n in runs:
            if type(first) is not int or type(n) is not int or not 0 <= first < first + n <= self.size >> 12: raise ValueError("outside guest RAM")
            part = data[at:at + (n << 12)]; self.mem.seek(self.base + (first << 12))
            if part and self.mem.write(part) != len(part): raise OSError("short write")
            at += len(part)
        if at < len(data): raise ValueError("too few pages")

    def u64(self, va): return struct.unpack("<Q", self.read(va, 8))[0]
    def u32(self, va): return struct.unpack("<I", self.read(va, 4))[0]

    def processes(self):
        """[{pid, parent, uid, name}], by following init_task.tasks."""
        t, c = layout()["task"], layout()["cred"]
        head = (self.init_task or symbol("init_task")) + t["tasks"]; at, out = self.u64(head), []
        while at != head and len(out) < 10000:          # a corrupted list must not hang the host
            task = at - t["tasks"]
            out.append({"pid": self.u32(task + t["tgid"]), "parent": self.u32(self.u64(task + t["real_parent"]) + t["tgid"]),
                        "uid": min(self.u32(self.u64(task + t["cred"]) + c[k]) for k in ("uid", "euid")),
                        "name": self.read(task + t["comm"], 16).split(b"\0")[0].decode(errors="replace")})
            at = self.u64(at)
        return out


def processes(shared_file, init_task=0):
    g = Guest(shared_file, init_task)
    with g.mem: return g.processes()


def compare(outside, inside_pids, program):
    """What the outside view knows that the inside report did not say."""
    family = {program}
    for _ in outside:                                    # parents may come after children
        family |= {p["pid"] for p in outside if p["parent"] in family}
    kernel = {2} | {p["pid"] for p in outside if p["parent"] == 2}
    mine = lambda p: p["pid"] in family or p["pid"] > program and not {p["pid"], p["parent"]} & kernel      # init starts nothing after the program
    return {"hidden": [p["name"] for p in outside if p["pid"] not in inside_pids and p["parent"] != 2 and p["pid"] != 2],
            "root": [p["name"] for p in outside if p["uid"] == 0 and mine(p)]}
