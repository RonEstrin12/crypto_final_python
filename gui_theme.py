"""
gui_theme.py - מערכת עיצוב משותפת לשרת וללקוח
מכיל: פלטת צבעים, גופנים, ורכיבי GUI מותאמים (Stepper, ModeCard, Badge)
"""

import tkinter as tk

# ═══════════════════════════════════════════════════════════
#  פלטת צבעים (Catppuccin Mocha - מודרני ונקי)
# ═══════════════════════════════════════════════════════════
class C:
    BG       = "#11111b"   # רקע ראשי (כהה מאוד)
    SURFACE  = "#181825"   # משטחים / כרטיסים
    SURFACE2 = "#1e1e2e"   # משטח משני
    ELEVATED = "#313244"   # אלמנטים מורמים
    HOVER    = "#45475a"   # מצב hover
    BORDER   = "#313244"   # גבולות

    TEXT     = "#cdd6f4"   # טקסט ראשי
    SUBTEXT  = "#a6adc8"   # טקסט משני
    MUTED    = "#6c7086"   # טקסט מעומעם

    # צבעי הדגשה
    BLUE     = "#89b4fa"
    GREEN    = "#a6e3a1"
    RED      = "#f38ba8"
    YELLOW   = "#f9e2af"
    PURPLE   = "#cba6f7"
    TEAL     = "#94e2d5"
    PEACH    = "#fab387"
    SKY      = "#89dceb"


# ═══════════════════════════════════════════════════════════
#  גופנים
# ═══════════════════════════════════════════════════════════
class F:
    TITLE   = ("Segoe UI", 18, "bold")
    H1      = ("Segoe UI", 14, "bold")
    H2      = ("Segoe UI", 12, "bold")
    BODY    = ("Segoe UI", 11)
    SMALL   = ("Segoe UI", 10)
    TINY    = ("Segoe UI", 9)
    MONO    = ("Consolas", 9)
    MONO_SM = ("Consolas", 8)


# ═══════════════════════════════════════════════════════════
#  StatusBadge - תג סטטוס צבעוני (●  טקסט)
# ═══════════════════════════════════════════════════════════
class StatusBadge(tk.Frame):
    def __init__(self, parent, **kw):
        super().__init__(parent, bg=kw.pop("bg", C.SURFACE2))
        self.dot = tk.Label(self, text="●", font=("Segoe UI", 11),
                            fg=C.MUTED, bg=self["bg"])
        self.dot.pack(side="left", padx=(0, 6))
        self.lbl = tk.Label(self, text="לא פעיל", font=F.BODY,
                            fg=C.SUBTEXT, bg=self["bg"])
        self.lbl.pack(side="left")

    def set(self, text, color):
        self.dot.config(fg=color)
        self.lbl.config(text=text, fg=color)


# ═══════════════════════════════════════════════════════════
#  Stepper - רשימת שלבים אנכית שנדלקת בזמן אמת
#  כל שלב: ○ ממתין → ◐ פעיל → ● הושלם (✓) / ✗ נכשל
# ═══════════════════════════════════════════════════════════
class Stepper(tk.Frame):
    PENDING = "pending"
    ACTIVE  = "active"
    DONE    = "done"
    FAIL    = "fail"

    def __init__(self, parent, steps, **kw):
        super().__init__(parent, bg=C.SURFACE, **kw)
        self.rows = []
        for i, (title, subtitle) in enumerate(steps):
            row = self._make_row(i, title, subtitle, last=(i == len(steps) - 1))
            self.rows.append(row)

    def _make_row(self, idx, title, subtitle, last=False):
        row = tk.Frame(self, bg=C.SURFACE)
        row.pack(fill="x", anchor="w")

        # עמודת האייקון + קו מחבר
        icon_col = tk.Frame(row, bg=C.SURFACE, width=34)
        icon_col.pack(side="left", fill="y")
        icon_col.pack_propagate(False)

        dot = tk.Label(icon_col, text="○", font=("Segoe UI", 13),
                       fg=C.MUTED, bg=C.SURFACE)
        dot.pack(pady=(1, 0))

        # קו אנכי מחבר (אלא אם השלב האחרון)
        line = None
        if not last:
            line = tk.Frame(icon_col, bg=C.BORDER, width=2, height=13)
            line.pack()

        # עמודת הטקסט
        txt_col = tk.Frame(row, bg=C.SURFACE)
        txt_col.pack(side="left", fill="x", expand=True, anchor="w")

        t = tk.Label(txt_col, text=title, font=F.TINY,
                     fg=C.SUBTEXT, bg=C.SURFACE, anchor="w", justify="left")
        t.pack(fill="x", anchor="w")

        s = tk.Label(txt_col, text=subtitle, font=("Segoe UI", 8),
                     fg=C.MUTED, bg=C.SURFACE, anchor="w", justify="left")
        s.pack(fill="x", anchor="w", pady=(0, 4 if not last else 0))

        return {"dot": dot, "line": line, "title": t, "sub": s}

    def set_state(self, idx, state):
        if idx < 0 or idx >= len(self.rows):
            return
        r = self.rows[idx]
        if state == self.PENDING:
            r["dot"].config(text="○", fg=C.MUTED)
            r["title"].config(fg=C.SUBTEXT)
        elif state == self.ACTIVE:
            r["dot"].config(text="◐", fg=C.YELLOW)
            r["title"].config(fg=C.YELLOW)
        elif state == self.DONE:
            r["dot"].config(text="●", fg=C.GREEN)
            r["title"].config(fg=C.TEXT)
            if r["line"]:
                r["line"].config(bg=C.GREEN)
        elif state == self.FAIL:
            r["dot"].config(text="✗", fg=C.RED)
            r["title"].config(fg=C.RED)

    def reset(self):
        for i, r in enumerate(self.rows):
            self.set_state(i, self.PENDING)
            if r["line"]:
                r["line"].config(bg=C.BORDER)


# ═══════════════════════════════════════════════════════════
#  ModeCard - כרטיס בחירת מצב הצפנה (קליק במקום radio)
# ═══════════════════════════════════════════════════════════
class ModeCard(tk.Frame):
    def __init__(self, parent, mode_id, icon, name, desc, accent, on_select, **kw):
        super().__init__(parent, bg=C.SURFACE2, bd=0,
                         highlightthickness=2,
                         highlightbackground=C.BORDER,
                         highlightcolor=C.BORDER, **kw)
        self.mode_id = mode_id
        self.accent = accent
        self.on_select = on_select
        self.selected = False

        pad = tk.Frame(self, bg=C.SURFACE2)
        pad.pack(fill="both", expand=True, padx=12, pady=10)

        head = tk.Frame(pad, bg=C.SURFACE2)
        head.pack(fill="x", anchor="w")

        self.icon_lbl = tk.Label(head, text=icon, font=("Segoe UI", 16),
                                 fg=accent, bg=C.SURFACE2)
        self.icon_lbl.pack(side="left", padx=(0, 8))

        self.name_lbl = tk.Label(head, text=name, font=F.H2,
                                 fg=C.TEXT, bg=C.SURFACE2)
        self.name_lbl.pack(side="left")

        self.check = tk.Label(head, text="", font=("Segoe UI", 12, "bold"),
                              fg=accent, bg=C.SURFACE2)
        self.check.pack(side="right")

        self.desc_lbl = tk.Label(pad, text=desc, font=F.TINY,
                                 fg=C.SUBTEXT, bg=C.SURFACE2,
                                 anchor="w", justify="left", wraplength=230)
        self.desc_lbl.pack(fill="x", anchor="w", pady=(6, 0))

        # קליקים על כל הרכיבים
        for w in (self, pad, head, self.icon_lbl, self.name_lbl, self.desc_lbl):
            w.bind("<Button-1>", lambda e: self._click())
            w.bind("<Enter>", lambda e: self._hover(True))
            w.bind("<Leave>", lambda e: self._hover(False))
            w.config(cursor="hand2")

    def _click(self):
        self.on_select(self.mode_id)

    def _hover(self, entering):
        if not self.selected:
            self.config(highlightbackground=self.accent if entering else C.BORDER)

    def set_selected(self, is_sel):
        self.selected = is_sel
        if is_sel:
            self.config(highlightbackground=self.accent, highlightcolor=self.accent)
            self.check.config(text="✓")
            self._set_bg(C.ELEVATED)
        else:
            self.config(highlightbackground=C.BORDER, highlightcolor=C.BORDER)
            self.check.config(text="")
            self._set_bg(C.SURFACE2)

    def _set_bg(self, color):
        self.config(bg=color)
        for child in self.winfo_children():
            self._recolor(child, color)

    def _recolor(self, widget, color):
        try:
            widget.config(bg=color)
        except tk.TclError:
            pass
        for c in widget.winfo_children():
            self._recolor(c, color)


# ═══════════════════════════════════════════════════════════
#  פונקציות עזר ליצירת רכיבים נפוצים
# ═══════════════════════════════════════════════════════════
def make_button(parent, text, command, accent=C.BLUE, fg=C.BG, **kw):
    """כפתור מעוצב עם אפקט hover"""
    btn = tk.Button(parent, text=text, command=command,
                    font=F.H2, bg=accent, fg=fg,
                    activebackground=accent, activeforeground=fg,
                    relief="flat", bd=0, padx=20, pady=9,
                    cursor="hand2", **kw)

    def on_enter(e):
        if btn["state"] != "disabled":
            btn.config(bg=_lighten(accent))

    def on_leave(e):
        if btn["state"] != "disabled":
            btn.config(bg=accent)

    btn.bind("<Enter>", on_enter)
    btn.bind("<Leave>", on_leave)
    return btn


def make_card(parent, **kw):
    """מסגרת כרטיס עם רקע ומסגרת עדינה"""
    return tk.Frame(parent, bg=C.SURFACE,
                    highlightthickness=1,
                    highlightbackground=C.BORDER,
                    highlightcolor=C.BORDER, **kw)


def section_label(parent, text, accent=C.GREEN, bg=C.BG):
    """כותרת מקטע קטנה"""
    return tk.Label(parent, text=text, font=F.H2, fg=accent, bg=bg)


def _lighten(hex_color):
    """מבהיר צבע במעט (לאפקט hover)"""
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    r = min(255, int(r * 1.15))
    g = min(255, int(g * 1.15))
    b = min(255, int(b * 1.15))
    return f"#{r:02x}{g:02x}{b:02x}"


# ═══════════════════════════════════════════════════════════
#  תיקון באג רינדור ב-macOS
#  ב-macOS, חלונות Tkinter נפתחים לעיתים לבנים/ריקים עד שמזיזים
#  אותם. ה"נדנוד" הזעיר הזה מאלץ ציור מחדש מיד אחרי הפתיחה.
# ═══════════════════════════════════════════════════════════
def fix_macos_render(root):
    def nudge():
        try:
            if not root.winfo_exists():
                return
            root.update_idletasks()
            w, h = root.winfo_width(), root.winfo_height()
            root.geometry(f"{w + 1}x{h + 1}")
            root.after(40, lambda: root.winfo_exists() and root.geometry(f"{w}x{h}"))
            root.update_idletasks()
        except Exception:
            pass
    # מריצים פעמיים ליתר ביטחון (מיד ואחרי שהחלון התייצב)
    root.after(100, nudge)
    root.after(400, nudge)
