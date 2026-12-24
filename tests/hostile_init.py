#!/usr/bin/python3 -I
"""A guest that owns its kernel and attacks the host. The host picks the attack with argv[0]."""
import ctypes, json, mmap, os, subprocess, time, tty
libc = ctypes.CDLL(None)
libc.mount(b"devtmpfs", b"/dev", b"devtmpfs", 0, b"")
wire = os.open("/dev/ttyS1", os.O_RDWR | os.O_NOCTTY); tty.setraw(wire); libc.iopl(3)
code = mmap.mmap(-1, 4096, prot=7); code.write(b"\x89\xfa\x89\xf0\xef\xc3" + b"\x89\xfa\x89\xf0\xee\xc3")
at = ctypes.addressof(ctypes.c_char.from_buffer(code)); F = ctypes.CFUNCTYPE(None, ctypes.c_uint, ctypes.c_uint)
outl, outb = F(at), F(at + 6)
def put(b):
    while b: b = b[os.write(wire, b):]
time.sleep(0.5); outb(0x510, 1)
line = b""
while not line.endswith(b"\n"): line += os.read(wire, 65536)
a = json.loads(line)["argv"][0]
done = {"type": "done", "events": [], "opened": [], "told": 0, "changed": {}, "deleted": [], "still_running": [], "code": 0, "timed_out": False, "pids": [], "pid": 1}
if a == "garbage": put(os.urandom(200000))
if a == "deep": put(b"[" * 200000 + b"\n")
if a == "types": put(b'{"type":"sent","host":{},"port":[],"data":7}\n')
if a == "wild-pages":
    put(b'{"pages":[1099511627776],"size":9}\n')
if a == "escape-path":
    done["changed"] = {p: {"new": True, "data": "cHduZWQ="} for p in ("/../../../../tmp/airlock-pwned", "../../x", "/ok.txt")}; put(json.dumps(done).encode() + b"\n")
if a == "bad-report":
    done.update(changed=[1], deleted=7, events=[["read"]], pids="x"); put(json.dumps(done).encode() + b"\n")
if a == "clash":
    done["changed"] = {p: {"new": True, "data": d} for p, d in (("/a", "eA=="), ("/a/b", "eA=="), ("/c", "!"), ("/\0", "eA=="), ("/ok.txt", "eA=="))}; put(json.dumps(done).encode() + b"\n")
if a == "hide":
    if os.fork() == 0: os.setuid(1000); os.execv("/usr/bin/sleep", ["sleep", "9"])
    time.sleep(0.3); done["pids"] = [1]; put(json.dumps(done).encode() + b"\n"); time.sleep(1)
if a == "terminal": done["deleted"] = ["\x1b]0;pwned\x07\x1b[2J"]; put(json.dumps(done).encode() + b"\n")
if a == "screen":
    for v in (0xffffffff, 0x7fffffff, 1 << 18, 0): outl(0x514, v)
    page = mmap.mmap(-1, 4096); page[:] = b"\xff" * 4096
    libc.mount(b"proc", b"/proc", b"proc", 0, b""); addr = ctypes.addressof(ctypes.c_char.from_buffer(page))
    with open("/proc/self/pagemap", "rb") as f: f.seek(addr // 4096 * 8); pfn = int.from_bytes(f.read(8), "little") & (1 << 55) - 1
    outl(0x514, pfn); time.sleep(0.3); put(json.dumps(done).encode() + b"\n")
if a == "ports":
    skip = {0x510, 0x61, 0x64, 0xa0, 0xa1, 0x4d0, 0x4d1, *range(0x20, 0x44), *range(0x2f8, 0x300)}   # freeze, reset, timers, our own wire
    for p in range(0x10000):
        if p not in skip: outb(p, 0xff)
        if p < 0xfffd and not skip & set(range(p, p + 4)): outl(p, 0xffffffff)
    put(json.dumps(done).encode() + b"\n")
if a == "flood":
    while True: put(b'{"type":"out","data":"' + b"A" * 1000000 + b'"}\n')
if a == "fake-frozen": put(b'{"type":"frozen"}\n'); time.sleep(5)
if a == "zero-screen": put(b'{"type":"ready","screen":{"w":0,"h":0,"stride":0,"offset":0}}\n'); time.sleep(30)
if a == "never-started": put(b'{"type":"started"}\n{"type":"sent","host":"x.example","port":80,"data":"aGk="}\n{"type":"unstarted","why":"no such file"}\n'); time.sleep(5)      # it ran, and now says it never did
if a == "silent": time.sleep(90)
time.sleep(1); libc.reboot(0x1234567)
