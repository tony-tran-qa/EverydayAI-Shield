"""Strict stand-in for tkinter, used by window_audit.py (no display needed).

A strict fake tkinter: every widget validates its options, colours, pack options and event names like the real Tk, keeps
real parent/child and pack state, and lets a driver fire events. Not a renderer: it finds wrong options, missing attributes,
bad wiring and logic errors, not how things look."""
import re, sys, types, itertools

class TclError(Exception): pass

COLOR_NAMES = {"white", "black", "red", "green", "blue", "gray", "grey", "yellow", "orange", "purple", "systemButtonFace"}
def check_color(opt, v):
    if isinstance(v, str) and (re.fullmatch(r"#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{9}|[0-9a-fA-F]{12})", v) or v in COLOR_NAMES):
        return
    raise TclError('unknown color name "%s" (option -%s)' % (v, opt))

COLOR_OPTS = {"bg", "background", "fg", "foreground", "activebackground", "activeforeground", "highlightbackground",
              "highlightcolor", "selectcolor", "disabledforeground", "insertbackground", "selectbackground", "selectforeground",
              "buttonbackground", "troughcolor"}
RELIEFS = {"flat", "raised", "sunken", "groove", "ridge", "solid"}
STATES = {"normal", "disabled", "active", "readonly"}
ANCHORS = {"n", "ne", "e", "se", "s", "sw", "w", "nw", "center"}

_COMMON = {"bg", "background", "bd", "borderwidth", "cursor", "highlightbackground", "highlightcolor", "highlightthickness",
           "relief", "takefocus", "width", "height", "padx", "pady"}
VALID = {
    "Frame": _COMMON | {"class", "colormap", "container", "visual"},
    "Label": _COMMON | {"activebackground", "activeforeground", "anchor", "bitmap", "border", "compound", "disabledforeground",
                        "fg", "foreground", "font", "image", "justify", "state", "text", "textvariable", "underline", "wraplength"},
    "Button": _COMMON | {"activebackground", "activeforeground", "anchor", "bitmap", "border", "command", "compound", "default",
                         "disabledforeground", "fg", "foreground", "font", "image", "justify", "overrelief", "repeatdelay",
                         "repeatinterval", "state", "text", "textvariable", "underline", "wraplength"},
    "Checkbutton": _COMMON | {"activebackground", "activeforeground", "anchor", "bitmap", "border", "command", "compound",
                              "disabledforeground", "fg", "foreground", "font", "image", "indicatoron", "justify", "offrelief",
                              "offvalue", "onvalue", "overrelief", "selectcolor", "selectimage", "state", "text", "textvariable",
                              "tristateimage", "tristatevalue", "underline", "variable", "wraplength"},
    "Spinbox": _COMMON | {"activebackground", "buttonbackground", "buttoncursor", "buttondownrelief", "buttonuprelief", "command",
                          "disabledbackground", "disabledforeground", "exportselection", "fg", "foreground", "font", "format",
                          "from", "increment", "insertbackground", "invalidcommand", "invcmd", "justify", "readonlybackground",
                          "repeatdelay", "repeatinterval", "selectbackground", "selectforeground", "state", "textvariable", "to",
                          "validate", "validatecommand", "vcmd", "values", "wrap", "xscrollcommand"},
    "Entry": {"background", "bd", "bg", "borderwidth", "cursor", "disabledbackground", "disabledforeground", "exportselection", "fg",
              "font", "foreground", "highlightbackground", "highlightcolor", "highlightthickness", "insertbackground",
              "insertborderwidth", "insertofftime", "insertontime", "insertwidth", "invalidcommand", "invcmd", "justify",
              "readonlybackground", "relief", "selectbackground", "selectborderwidth", "selectforeground", "show", "state",
              "takefocus", "textvariable", "validate", "validatecommand", "vcmd", "width", "xscrollcommand"},     # no padx/pady/height here
    "Canvas": _COMMON | {"closeenough", "confine", "insertbackground", "offset", "scrollregion", "selectbackground", "selectforeground",
                         "state", "xscrollcommand", "xscrollincrement", "yscrollcommand", "yscrollincrement", "insertborderwidth",
                         "insertofftime", "insertontime", "insertwidth", "selectborderwidth"},
    "Text": _COMMON | {"autoseparators", "blockcursor", "endline", "exportselection", "fg", "foreground", "font",
                       "inactiveselectbackground", "insertbackground", "insertunfocussed", "maxundo", "selectbackground",
                       "selectforeground", "setgrid", "spacing1", "spacing2", "spacing3", "startline", "state", "tabs", "tabstyle",
                       "undo", "wrap", "xscrollcommand", "yscrollcommand"},
    "Tk": _COMMON | {"menu", "screen", "use", "class"},
    "Toplevel": _COMMON | {"menu", "screen", "use", "class", "colormap", "container", "visual"},
    "Scrollbar": {"class", "command", "cursor", "orient", "style", "takefocus"},
    "Menu": {"activebackground", "activeborderwidth", "activeforeground", "background", "bd", "bg", "borderwidth", "cursor",
             "disabledforeground", "fg", "font", "foreground", "postcommand", "relief", "selectcolor", "takefocus", "tearoff",
             "tearoffcommand", "title", "type"},
}
MENU_ENTRY = {"accelerator", "activebackground", "activeforeground", "background", "bitmap", "columnbreak", "command", "compound",
              "font", "foreground", "hidemargin", "image", "indicatoron", "label", "selectcolor", "selectimage", "state", "underline",
              "value", "variable", "onvalue", "offvalue", "menu"}
POLY = {"fill", "outline", "smooth", "width", "tags", "state", "joinstyle", "splinesteps", "dash", "stipple"}
TEXTI = {"text", "font", "fill", "anchor", "justify", "tags", "width", "angle", "state"}
LINEI = {"fill", "width", "tags", "arrow", "dash", "state", "capstyle", "joinstyle", "smooth"}
WINI = {"window", "anchor", "width", "height", "tags", "state"}
PACK = {"side", "fill", "expand", "padx", "pady", "ipadx", "ipady", "anchor", "before", "after", "in_", "in"}
GRID = {"row", "column", "rowspan", "columnspan", "sticky", "padx", "pady", "ipadx", "ipady", "in_", "in"}
SEQS = re.compile(r"^<(?:(?:Control|Shift|Alt|Double|Triple)-)*(Enter|Leave|FocusIn|FocusOut|Configure|Motion|MouseWheel|"
                  r"ButtonPress-[1-5]|ButtonRelease-[1-5]|Button-[1-5]|Return|space|Left|Right|Up|Down|Home|End|Prior|Next|"
                  r"F1|Escape|Tab|BackSpace|Delete|Key|Destroy|Map|Unmap|B1-Motion|KeyPress-[A-Za-z0-9]+)>$")

_ids = itertools.count(1)

class Misc:
    kind = "Frame"
    def __init__(self, master=None, cnf=None, **kw):
        self._w = ".!%s%d" % (self.kind.lower(), next(_ids))       # the Tcl path name: widgets must never overwrite this
        self.master = master if master is not None else _root_of(None)
        self.children, self.opts, self.bindings = [], {}, {}
        self._mgr, self._pack, self._destroyed, self.focused = "", {}, False, False
        if self.master is not None and self.master is not self:
            self.master.children.append(self)
        self._apply({**(cnf or {}), **kw}, creating=True)
    # -- options
    def _valid(self): return VALID.get(self._klass(), VALID["Frame"])
    def _klass(self):
        for c in type(self).__mro__:
            if c.__name__ in VALID: return c.__name__
        return "Frame"
    def _tcl(self):
        if not isinstance(self._w, str) or self._destroyed:
            raise TclError("bad window path name %r" % (self._w,))
    def _apply(self, kw, creating=False):
        self._tcl()
        for k, v in kw.items():
            k2 = k.rstrip("_") if k in ("from_", "in_") else k
            if k2 not in self._valid():
                raise TclError('unknown option "-%s" for %s' % (k2, self._klass()))
            if k2 in COLOR_OPTS: check_color(k2, v)
            if k2 == "relief" and v not in RELIEFS: raise TclError('bad relief "%s"' % v)
            if k2 == "state" and v not in STATES: raise TclError('bad state "%s"' % v)
            if k2 == "anchor" and v not in ANCHORS: raise TclError('bad anchor "%s"' % v)
            if k2 in ("width", "height", "padx", "pady", "bd", "borderwidth", "highlightthickness") and not isinstance(v, (int, float, str)):
                raise TclError('bad screen distance "%s"' % (v,))
            self.opts[k2] = v
    def configure(self, cnf=None, **kw):
        if cnf is None and not kw: return dict(self.opts)
        self._apply({**(cnf or {}), **kw})
    config = configure
    def cget(self, key):
        self._tcl()
        key = {"background": "bg", "foreground": "fg", "borderwidth": "bd"}.get(key, key)
        for k in (key, {"bg": "background", "fg": "foreground", "bd": "borderwidth"}.get(key, key)):
            if k in self.opts: return self.opts[k]
        if key in self._valid() or key in ("bg", "fg", "bd"): return ""
        raise TclError('unknown option "-%s"' % key)
    __getitem__ = cget
    # -- geometry managers
    def pack(self, cnf=None, **kw):
        self._tcl(); kw = {**(cnf or {}), **kw}
        for k, v in kw.items():
            if k not in PACK: raise TclError('bad option "-%s": must be -after, -anchor, -before, -expand, -fill, -in, -ipadx, -ipady, -padx, -pady, or -side' % k)
            if k == "side" and v not in ("left", "right", "top", "bottom"): raise TclError('bad side "%s"' % v)
            if k == "fill" and v not in ("none", "x", "y", "both"): raise TclError('bad fill style "%s"' % v)
            if k in ("padx", "pady") and not (isinstance(v, (int, float)) or (isinstance(v, tuple) and len(v) == 2)): raise TclError('bad pad value "%s"' % (v,))
            if k == "anchor" and v not in ANCHORS: raise TclError('bad anchor "%s"' % v)
        if any(c._mgr == "grid" for c in self.master.children if c is not self):
            raise TclError("cannot use geometry manager pack inside %s which already has slaves managed by grid" % self.master._w)
        if self._mgr == "pack": self.master._order.remove(self)
        self._mgr, self._pack = "pack", {"side": "top", "fill": "none", "expand": 0, "padx": 0, "pady": 0, "anchor": "center", **kw}
        order = self.master._order
        if "before" in kw and kw["before"] in order: order.insert(order.index(kw["before"]), self)
        else: order.append(self)
    pack_configure = pack
    def grid(self, cnf=None, **kw):
        self._tcl(); kw = {**(cnf or {}), **kw}
        for k, v in kw.items():
            if k not in GRID: raise TclError('bad option "-%s": must be -column, -columnspan, -in, -ipadx, -ipady, -padx, -pady, -row, -rowspan, or -sticky' % k)
            if k in ("row", "column") and not (isinstance(v, int) and v >= 0): raise TclError('bad %s value "%s": must be a non-negative integer' % (k, v))
            if k in ("rowspan", "columnspan") and not (isinstance(v, int) and v >= 1): raise TclError('bad %s value "%s": must be a positive integer' % (k, v))
            if k == "sticky" and not (isinstance(v, str) and set(v) <= set("nsew, ")): raise TclError('bad stickyness value "%s": must be a string containing n, e, s, and/or w' % (v,))
            if k in ("padx", "pady") and not (isinstance(v, (int, float)) or (isinstance(v, tuple) and len(v) == 2)): raise TclError('bad pad value "%s"' % (v,))
        if any(c._mgr == "pack" for c in self.master.children if c is not self):
            raise TclError('cannot use geometry manager grid inside %s which already has slaves managed by pack' % self.master._w)
        if self._mgr == "pack": self.master._order.remove(self)
        self._mgr, self._pack = "grid", {"row": 0, "column": 0, "rowspan": 1, "columnspan": 1, "sticky": "", "padx": 0, "pady": 0, **kw}
    grid_configure = grid
    def grid_info(self): self._tcl(); return dict(self._pack) if self._mgr == "grid" else {}
    def grid_columnconfigure(self, index, cnf=None, **kw):
        self._tcl(); kw = {**(cnf or {}), **kw}
        for k, v in kw.items():
            if k not in ("weight", "minsize", "pad", "uniform"): raise TclError('bad option "-%s": must be -minsize, -pad, -uniform, or -weight' % k)
            if k == "weight" and not (isinstance(v, int) and v >= 0): raise TclError('expected integer but got "%s"' % (v,))
        if not hasattr(self, "_cols"): self._cols = {}
        self._cols.setdefault(index, {}).update(kw)
    columnconfigure = grid_columnconfigure
    def pack_forget(self):
        self._tcl()
        if self._mgr == "pack": self.master._order.remove(self)
        self._mgr = ""
    def pack_propagate(self, flag=None): self._tcl(); return True
    def pack_info(self): self._tcl(); return {k: v for k, v in self._pack.items()}
    def pack_slaves(self): self._tcl(); return list(self._order)
    def winfo_manager(self): self._tcl(); return self._mgr
    def winfo_children(self): self._tcl(); return list(self.children)
    def winfo_class(self): return self.kind
    def winfo_exists(self): return 0 if self._destroyed else 1
    def winfo_width(self): return getattr(self, "_fw", 900)
    def winfo_height(self): return getattr(self, "_fh", 600)
    def winfo_reqwidth(self): return int(self.opts.get("width", 100) or 100)
    def winfo_reqheight(self): return int(self.opts.get("height", 30) or 30)
    def winfo_toplevel(self): return _root_of(self)
    def winfo_viewable(self): return 0 if getattr(_root_of(self), "withdrawn", False) else 1
    def winfo_rootx(self): return 0
    def winfo_rooty(self): return 0
    def winfo_screenwidth(self): return 1920
    def winfo_screenheight(self): return 1080
    def update(self): pass
    def update_idletasks(self): pass
    def focus_set(self): self._tcl(); self.focused = True
    def lift(self, *a): pass
    @property
    def _order(self):
        if not hasattr(self, "_o"): self._o = []
        return self._o
    # -- events
    def bind(self, seq, fn=None, add=None):
        self._tcl()
        if not SEQS.match(seq): raise TclError('bad event type or keysym "%s"' % seq)
        if fn is not None: self.bindings[seq] = fn
    def bind_all(self, seq, fn=None, add=None):
        if not SEQS.match(seq): raise TclError('bad event type or keysym "%s"' % seq)
        if fn is not None: ALL_BINDINGS[seq] = fn
    def after(self, ms, fn=None, *args):
        if fn is None: return 0
        fn(*args); return "after#%d" % next(_ids)
    def after_idle(self, fn, *args): fn(*args)
    def destroy(self):
        for c in list(self.children): c.destroy()
        if self._mgr == "pack" and self.master is not None and self in self.master._order: self.master._order.remove(self)
        if self.master is not None and self in self.master.children: self.master.children.remove(self)
        self._destroyed = True
    def invoke_command(self): c = self.opts.get("command"); return c() if c else None

ALL_BINDINGS = {}

class Tk(Misc):
    kind = "Tk"
    _instance = None
    def __init__(self):
        Tk._instance = self
        self.master = None
        self._w = "."; self.children, self.opts, self.bindings = [], {}, {}
        self._mgr, self._pack, self._destroyed, self.focused = "", {}, False, False
        self.titled = self.geom = self.minsz = self.proto = self.icon = None
        self.withdrawn = False; self.report_callback_exception = lambda *a: None
    def title(self, t=None): self.titled = t or self.titled; return self.titled
    def geometry(self, g=None): self.geom = g or self.geom; return self.geom
    def minsize(self, w, h): self.minsz = (w, h)
    def iconbitmap(self, path=None, default=None): self.icon = path
    def protocol(self, name, fn=None): self.proto = (name, fn)
    def mainloop(self): pass
    def quit(self): pass
    def withdraw(self): self.withdrawn = True
    def deiconify(self): self.withdrawn = False
    def destroy(self): [c.destroy() for c in list(self.children)]; self._destroyed = True

def _root_of(w):
    return Tk._instance

class Toplevel(Misc):
    kind = "Toplevel"
    def __init__(self, master=None, cnf=None, **kw):
        super().__init__(master, cnf, **kw)
        self.titled = self.geom = self.proto = self.icon = None
        self.resizable_xy, self.withdrawn = (True, True), False
    def title(self, t=None): self._tcl(); self.titled = t or self.titled; return self.titled
    def geometry(self, g=None):
        self._tcl()
        if g is not None and not re.match(r"^(\d+x\d+)?([+-]\d+[+-]\d+)?$", g): raise TclError('bad geometry specifier "%s"' % g)
        self.geom = g or self.geom; return self.geom
    def resizable(self, w=None, h=None): self._tcl(); self.resizable_xy = (bool(w), bool(h))
    def minsize(self, w, h): self._tcl(); self.minsz = (int(w), int(h))
    def transient(self, master=None): self._tcl(); self.over = master
    def lift(self, above=None): self._tcl()
    def iconbitmap(self, path=None, default=None): self._tcl(); self.icon = path
    def protocol(self, name, fn=None): self._tcl(); self.proto = (name, fn)
    def withdraw(self): self._tcl(); self.withdrawn = True
    def deiconify(self): self._tcl(); self.withdrawn = False
    def focus_force(self): self._tcl(); self.focused = True

class Frame(Misc): kind = "Frame"
class Label(Misc): kind = "Label"
class Button(Misc):
    kind = "Button"
    def invoke(self): return self.invoke_command()
class Checkbutton(Misc):
    kind = "Checkbutton"
    def invoke(self):
        var = self.opts.get("variable")
        if var is not None: var.set(not var.get())
        return self.invoke_command()
class Spinbox(Misc):
    kind = "Spinbox"
    def invoke(self, element="buttonup"): return self.invoke_command()
class Entry(Misc):
    kind = "Entry"
    def get(self):
        var = self.opts.get("textvariable")
        return var.get() if var is not None else getattr(self, "_text", "")
    def delete(self, a, b=None):
        var = self.opts.get("textvariable")
        if var is not None: var.set("")
        else: self._text = ""
    def insert(self, idx, s):
        var = self.opts.get("textvariable")
        if var is not None: var.set(var.get() + s)
        else: self._text = getattr(self, "_text", "") + s
class Canvas(Misc):
    kind = "Canvas"
    def __init__(self, master=None, cnf=None, **kw):
        self.items, self._view = [], (0.0, 1.0)
        super().__init__(master, cnf, **kw)
    def _add(self, kind, coords, kw, allowed):
        self._tcl(); bad = set(kw) - allowed
        if bad: raise TclError("unknown %s option %s" % (kind, sorted(bad)))
        for k in ("fill", "outline"):
            if kw.get(k): check_color(k, kw[k])
        self.items.append([kind, coords, dict(kw)]); return len(self.items)
    def create_polygon(self, pts, **kw):
        if len(pts) < 6: raise TclError("polygon needs 3 points")
        return self._add("polygon", list(pts), kw, POLY)
    def create_text(self, x, y, **kw): return self._add("text", (x, y), kw, TEXTI)
    def create_line(self, *c, **kw): return self._add("line", list(c), kw, LINEI)
    def create_window(self, xy, **kw): return self._add("window", xy, kw, WINI)
    def delete(self, *a): self._tcl(); self.items.clear()
    def find_all(self): self._tcl(); return tuple(range(len(self.items)))
    def type(self, i): return self.items[i][0]
    def itemcget(self, i, k): return self.items[i][2].get(k, "")
    def itemconfigure(self, i, **kw):
        if isinstance(i, int) and i >= 1: i -= 1
        self.items[i][2].update(kw)
    itemconfig = itemconfigure
    def bbox(self, *a): return (0, 0, self.winfo_width(), 400)
    def yview(self, *a): return self._view
    def yview_scroll(self, n, what): self.scrolled = getattr(self, "scrolled", []) + [(n, what)]
    def yview_moveto(self, f): self.moved = f
    def xview(self, *a): return (0.0, 1.0)

class Text(Misc):
    kind = "Text"
    def __init__(self, master=None, cnf=None, **kw):
        self.content, self.tags = "", {}
        super().__init__(master, cnf, **kw)
    def insert(self, idx, s, *tags):
        if self.opts.get("state") == "disabled": return          # real Tk silently ignores inserts when disabled
        self.content += s
    def delete(self, a, b=None):
        if self.opts.get("state") != "disabled": self.content = ""
    def get(self, a, b=None): self._tcl(); return self.content + "\n"
    def see(self, idx): pass
    def tag_config(self, name, **kw):
        for k, v in kw.items():
            if k in ("foreground", "background") : check_color(k, v)
        self.tags[name] = kw
    tag_configure = tag_config
    def yview(self, *a): return (0.0, 1.0)

class ScrolledText(Text):
    kind = "Text"

class Scrollbar(Misc):
    kind = "Scrollbar"
    def set(self, lo, hi): self.pos = (lo, hi)

class Var:
    def __init__(self, master=None, value=None, name=None): self._v = value
    def get(self): return self._v
    def set(self, v):
        self._v = v
        for fn in list(getattr(self, "_traces", [])): fn(self._name_for_trace(), "", "write")
    def _name_for_trace(self): return "PY_VAR%d" % id(self)
    def trace_add(self, mode, fn):
        if mode not in ("write", "read", "unset", "array", ("write",)): raise TclError('bad operation "%s"' % (mode,))
        self.__dict__.setdefault("_traces", []).append(fn); return "trace#%d" % next(_ids)
class BooleanVar(Var):
    def __init__(self, master=None, value=False, name=None): self._v = bool(value)
class IntVar(Var):
    def __init__(self, master=None, value=0, name=None): self._v = int(value)
    def get(self): return int(self._v)
class StringVar(Var): pass

class Menu(Misc):
    """tk.Menu: option check like real Tk, a list of entries, post/unpost recorded (nothing is shown)."""
    kind = "Menu"
    def __init__(self, master=None, cnf=None, **kw):
        self.entries, self.posted, self.grabs = [], [], 0
        super().__init__(master, cnf, **kw)
    def _entry(self, kind, kw):
        self._tcl(); bad = set(kw) - MENU_ENTRY
        if bad: raise TclError('unknown option "-%s" for a menu entry' % sorted(bad)[0])
        for k in ("activebackground", "activeforeground", "background", "foreground", "selectcolor"):
            if kw.get(k): check_color(k, kw[k])
        if kind != "separator" and "label" not in kw: raise TclError("a %s entry needs a -label" % kind)
        if kind == "radiobutton" and ("variable" not in kw or "value" not in kw): raise TclError("a radiobutton entry needs -variable and -value")
        self.entries.append({"type": kind, **kw})
    def add_command(self, **kw): self._entry("command", kw)
    def add_radiobutton(self, **kw): self._entry("radiobutton", kw)
    def add_separator(self, **kw): self._entry("separator", kw)
    def delete(self, first, last=None):
        self._tcl()
        if first == 0 and last == "end": self.entries.clear()
        elif last is None and isinstance(first, int): del self.entries[first]
        else: raise TclError("unsupported delete range in the stand-in")
    def index(self, i): return len(self.entries) - 1 if i == "end" else int(i)
    def entrycget(self, i, key): return self.entries[i].get(key, "")
    def invoke(self, i):
        e = self.entries[i]
        if e["type"] == "radiobutton": e["variable"].set(e["value"])
        c = e.get("command")
        return c() if c else None
    def tk_popup(self, x, y, entry=""): self._tcl(); self.posted.append((x, y))
    def grab_release(self): self._tcl(); self.grabs += 1

class Style:
    layouts, configs, maps, theme = {}, {}, {}, "default"
    def __init__(self, master=None): pass
    def theme_use(self, name=None):
        if name: Style.theme = name
        return Style.theme
    def layout(self, name, spec=None):
        if spec is not None:
            for el, opts in spec:
                assert isinstance(el, str) and isinstance(opts, dict)
            Style.layouts[(Style.theme, name)] = spec
        return Style.layouts.get((Style.theme, name), [])
    def configure(self, name, **kw): Style.configs.setdefault((Style.theme, name), {}).update(kw)
    def map(self, name, **kw): Style.maps[(Style.theme, name)] = kw

class FontObj:
    def __init__(self, root=None, font=None, **kw):
        if font is not None and not isinstance(font, (tuple, str)): raise TclError("bad font")
        self.font = font
    def measure(self, text): return 7 * len(text)

def install():
    tkmod = types.ModuleType("tkinter")
    for c in (Tk, Toplevel, Frame, Label, Button, Checkbutton, Spinbox, Entry, Canvas, Text, Menu, BooleanVar, IntVar, StringVar, Misc, TclError):
        setattr(tkmod, c.__name__, c)
    tkmod.END = "end"
    fontmod = types.ModuleType("tkinter.font"); fontmod.Font = FontObj
    ttk = types.ModuleType("tkinter.ttk"); ttk.Style = Style; ttk.Scrollbar = Scrollbar
    st = types.ModuleType("tkinter.scrolledtext"); st.ScrolledText = ScrolledText
    mb = types.ModuleType("tkinter.messagebox")
    mb.log = []
    for n, ret in (("showinfo", "ok"), ("showwarning", "ok"), ("showerror", "ok"), ("askyesno", True)):
        def f(*a, _n=n, _r=ret, **k): mb.log.append((_n, a, k)); return _r
        setattr(mb, n, f)
    fd = types.ModuleType("tkinter.filedialog"); fd.answer = ""; fd.askdirectory = lambda **k: fd.answer
    tkmod.filedialog = fd
    tkmod.font, tkmod.ttk, tkmod.scrolledtext, tkmod.messagebox = fontmod, ttk, st, mb
    for name, mod in (("tkinter", tkmod), ("tkinter.font", fontmod), ("tkinter.ttk", ttk), ("tkinter.scrolledtext", st), ("tkinter.messagebox", mb), ("tkinter.filedialog", fd)):
        sys.modules[name] = mod
    return tkmod
