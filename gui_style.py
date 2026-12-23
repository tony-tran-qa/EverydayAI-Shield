"""ttk parts that cannot be drawn by hand: tables, drop-downs, scroll bars, nested tabs.

Call once, right after the root window exists and BEFORE building any widget:

    style = ttk.Style()
    style.theme_use("clam")          # first: the other style changes apply to the current theme
    gui_style.apply(style)

Adapted from EverydayAI-Handler's _style_widgets() (Dec 2026) so every product gets the same Treeview, Combobox, Notebook
and slim scroll bars. Colours and fonts come only from gui_theme."""
import tkinter as tk

from gui_theme import COLORS, FONT_BODY, FONT_BTN, FONT_SECTION

COMBO_STYLE = "Handler.TCombobox"     # kept under this name so gui_forms.make_field and existing apps need no change


def apply(style):
    """Dark Treeview, Combobox, Notebook and slim scroll bars on a ttk.Style that already uses the 'clam' theme."""
    c = COLORS
    page = c["bg_content"]
    style.configure("Treeview", background=page, fieldbackground=page, foreground=c["text_body"], borderwidth=1,
                    bordercolor=c["input_border"], lightcolor=page, darkcolor=page, rowheight=26, font=FONT_BODY)
    # heading text starts where the cell text starts (4px in), on both the left and the right edge
    style.configure("Treeview.Heading", background=c["bg_toolbar"], foreground=c["text_muted"], font=FONT_BTN,
                    relief="flat", borderwidth=0, padding=(4, 6, 4, 6))
    style.map("Treeview", background=[("selected", c["bg_select"])], foreground=[("selected", "#ffffff")])
    style.map("Treeview.Heading", background=[("active", c["bg_toolbar"])])
    for name in ("TCombobox", COMBO_STYLE):
        style.configure(name, fieldbackground=c["bg_input"], background=c["bg_input"], foreground=c["text_primary"],
                        arrowcolor=c["text_muted"], bordercolor=c["bg_input"], lightcolor=c["bg_input"],
                        darkcolor=c["bg_input"], arrowsize=14, padding=4)
        style.map(name, fieldbackground=[("readonly", c["bg_input"])], foreground=[("readonly", c["text_primary"])],
                  background=[("active", c["bg_input"]), ("readonly", c["bg_input"])],
                  selectbackground=[("readonly", c["bg_input"])], selectforeground=[("readonly", c["text_primary"])])
    style.configure("TNotebook", background=page, borderwidth=0)
    style.configure("TNotebook.Tab", background=c["bg_tab_inactive"], foreground=c["text_muted"], padding=[14, 6],
                    font=FONT_SECTION)
    style.map("TNotebook.Tab", background=[("selected", page)], foreground=[("selected", c["text_primary"])],
              padding=[("selected", [14, 6])], expand=[("selected", [0, 0, 0, 0])])   # selected tab keeps its size
    try:        # slim dark scroll bars without arrow buttons
        for orient, sticky in (("Vertical", "ns"), ("Horizontal", "we")):
            name = f"{orient}.TScrollbar"
            style.layout(name, [(f"{orient}.Scrollbar.trough", {"sticky": sticky, "children": [
                (f"{orient}.Scrollbar.thumb", {"expand": "1", "sticky": "nswe"})]})])
            style.configure(name, background=c["scroll_thumb"], troughcolor=page, bordercolor=page,
                            lightcolor=c["scroll_thumb"], darkcolor=c["scroll_thumb"], relief="flat", borderwidth=0,
                            gripcount=0, arrowsize=10, width=10)
            style.map(name, background=[("pressed", c["scroll_thumb_active"]), ("active", c["scroll_thumb_active"])])
    except tk.TclError:
        pass        # the theme refused: the stock scroll bars stay


def option_defaults(root):
    """Drop-down list colours (the popup of a ttk.Combobox is a plain Tk listbox)."""
    c = COLORS
    root.option_add("*TCombobox*Listbox.background", c["bg_input"])
    root.option_add("*TCombobox*Listbox.foreground", c["text_primary"])
    root.option_add("*TCombobox*Listbox.selectBackground", c["primary_bg"])
    root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")
    root.option_add("*TCombobox*Listbox.font", FONT_BODY)
