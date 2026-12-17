"""The program's window on your desktop.

Pixels come out of guest memory through a shared file; keys and clicks go in as plain numbers. Nothing else
crosses, so there is no display protocol for the guest to attack.
"""
import mmap, struct, threading

import gi
gi.require_version("Gtk", "4.0"); gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GLib, Gtk


def pixels(shared, info):
    """One frame as bytes, or None. `info` is the guest's word, so check it against the pages really shared."""
    w, h, stride, offset = (int(info[k]) for k in ("w", "h", "stride", "offset"))
    if not (0 < w <= 4096 and 0 < h <= 4096 and w * 4 <= stride <= 16384 and 0 <= offset <= 65536): return None
    if 4096 + offset + stride * h > len(shared) or offset + stride * h > struct.unpack_from("<I", shared, 24)[0] * 4096: return None
    return w, h, stride, shared[4096 + offset:4096 + offset + stride * h]


def screen_info(s):
    """The guest's description of its screen, or ValueError."""
    info = {k: int(s[k]) for k in ("w", "h", "stride", "offset")}
    if not (0 < info["w"] <= 4096 and 0 < info["h"] <= 4096): raise ValueError("impossible screen")
    return info


class Window:
    def __init__(self, session, title):
        self.s, self.title, self.info, self.seen, self.map, self.over = session, title, None, -1, None, False
        self.loop = GLib.MainLoop()
        self.win = Gtk.Window(title=f"{title} (airlock)", default_width=1024, default_height=760)
        bar = Gtk.HeaderBar(); self.win.set_titlebar(bar)
        for text, tip, act in (("Checkpoint", "Remember this moment", self.checkpoint), ("Rewind", "Go back to the last checkpoint", self.rewind),
                               ("Finish", "Stop it and see what it did", self.finish)):
            b = Gtk.Button(label=text, tooltip_text=tip, focusable=False); b.connect("clicked", lambda _, act=act: act())
            (bar.pack_end if text == "Finish" else bar.pack_start)(b)
        self.pic = Gtk.Picture(content_fit=Gtk.ContentFit.CONTAIN, focusable=True, hexpand=True, vexpand=True); self.win.set_child(self.pic)
        self.win.connect("close-request", lambda *_: self.finish() or True)
        key = Gtk.EventControllerKey(); self.win.add_controller(key); key.set_propagation_phase(Gtk.PropagationPhase.CAPTURE)
        key.connect("key-pressed", lambda _, v, code, st: self.send(key=code, down=True) or True)
        key.connect("key-released", lambda _, v, code, st: self.send(key=code, down=False) or None)
        move = Gtk.EventControllerMotion(); self.pic.add_controller(move); move.connect("motion", lambda _, x, y: self.send(move=self.at(x, y)))
        click = Gtk.GestureClick(button=0); self.pic.add_controller(click)
        click.connect("pressed", lambda g, n, x, y: self.send(move=self.at(x, y), button=g.get_current_button(), down=True))
        click.connect("released", lambda g, n, x, y: self.send(move=self.at(x, y), button=g.get_current_button(), down=False))
        wheel = Gtk.EventControllerScroll(flags=Gtk.EventControllerScrollFlags.VERTICAL | Gtk.EventControllerScrollFlags.DISCRETE); self.pic.add_controller(wheel)
        wheel.connect("scroll", lambda _, dx, dy: [self.send(button=5 if dy > 0 else 4, down=d) for d in (True, False)] and True)
        GLib.timeout_add(33, self.draw); self.listen(); self.win.present()

    def at(self, x, y):
        """Widget position to guest pixel: the picture is scaled and centred."""
        if not self.info: return [0, 0]
        w, h = self.info["w"], self.info["h"]; k = min(self.pic.get_width() / w, self.pic.get_height() / h) or 1
        clamp = lambda v, top: max(0, min(top - 1, int(v)))
        return [clamp((x - (self.pic.get_width() - w * k) / 2) / k, w), clamp((y - (self.pic.get_height() - h * k) / 2) / k, h)]

    def send(self, **m):
        try: self.s.world.send(**m)
        except OSError: pass

    def listen(self):
        world = self.s.world; self.map = None; self.seen = -1
        def reader():
            for m in world: GLib.idle_add(self.message, world, m)
            GLib.idle_add(self.message, world, None)
        threading.Thread(target=reader, daemon=True).start()

    def message(self, world, m):
        if world is not self.s.world or self.over: return        # from a past we left
        try:
            if m and m.get("type") == "ready": self.info = screen_info(m["screen"])
            if m is None or self.s.handle(m): self.over = True; self.loop.quit()
        except (KeyError, TypeError, ValueError, RuntimeError, OSError): self.over = True; self.loop.quit()
        if world is not self.s.world: self.win.set_title(f"{self.title} (airlock, checkpoint {len(self.s.frozen)})"); self.listen()

    def draw(self):
        if self.over: return False
        try:
            if not self.map:
                with open(self.s.world.shared, "rb") as f: self.map = mmap.mmap(f.fileno(), 0, prot=mmap.PROT_READ)
        except (OSError, ValueError): return True                 # the copy is still starting
        n = struct.unpack_from("<I", self.map, 20)[0]
        if self.info and n != self.seen:
            self.seen = n; frame = pixels(self.map, self.info)
            if frame:
                w, h, stride, data = frame
                self.pic.set_paintable(Gdk.MemoryTexture.new(w, h, Gdk.MemoryFormat.B8G8R8X8, GLib.Bytes.new(data), stride))
        return True

    def checkpoint(self):
        try: self.s.checkpoint()
        except OSError: pass                                      # it is already gone

    def rewind(self): self.s.rewind(); self.listen()
    def finish(self):
        self.send(finish=True)
        world = self.s.world; GLib.timeout_add_seconds(15, lambda: world.cut() and False)      # a guest that ignores us does not keep the window


def run(session, title):
    Gtk.init()
    w = Window(session, title); w.loop.run(); w.win.destroy()
    while GLib.MainContext.default().iteration(False): pass
    return session.report()
