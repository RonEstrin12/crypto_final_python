"""
client.py - לקוח תקשורת מאובטחת עם GUI מקצועי
תומך ב-3 מצבי הצפנה: Hybrid (RSA+AES) | AES בלבד | RSA בלבד
מציג Stepper חי של שלבי הפרוטוקול + גלריית תמונות
"""

import io
import json
import os
import socket
import threading
import tkinter as tk
from tkinter import scrolledtext, messagebox
from PIL import Image, ImageTk

import crypto_utils as cu
from gui_theme import (C, F, StatusBadge, Stepper, ModeCard,
                       make_button, make_card, section_label, fix_macos_render)

HOST = "localhost"
PORT = 9999

# הגדרת המצבים: שלבי ה-Stepper שונים לכל מצב
MODES = {
    "hybrid": {
        "icon": "🔀", "name": "היברידית", "accent": C.BLUE,
        "desc": "RSA להחלפת מפתח + AES לתקשורת. הסטנדרט בתעשייה.",
        "uses_aes": True,
        "steps": [
            ("חיבור TCP", "פתיחת ערוץ לשרת"),
            ("קבלת מפתח CA", "עוגן האמון הציבורי"),
            ("קבלת תעודה", "Certificate חתום"),
            ("אימות חתימה", "וידוא מול CA"),
            ("יצירת מפתח AES", "מפתח סימטרי אקראי"),
            ("הצפנת מפתח ב-RSA", "החלפת מפתח מאובטחת"),
            ("אימות משתמש", "שם משתמש + סיסמה"),
            ("קבלת תמונות", "מוצפנות AES"),
        ],
    },
    "aes_only": {
        "icon": "⚡", "name": "AES בלבד", "accent": C.GREEN,
        "desc": "הצפנה סימטרית בלבד. המפתח נגזר מהסיסמה (משותף מראש).",
        "uses_aes": True,
        "steps": [
            ("חיבור TCP", "פתיחת ערוץ לשרת"),
            ("גזירת מפתח", "מפתח AES מהסיסמה"),
            ("אימות משתמש", "מוצפן AES"),
            ("קבלת תמונות", "מוצפנות AES"),
        ],
    },
    "rsa_only": {
        "icon": "🔒", "name": "RSA בלבד", "accent": C.PEACH,
        "desc": "אסימטרי לכל התקשורת. בטוח אך איטי — ממחיש למה צריך היברידי.",
        "uses_aes": False,
        "steps": [
            ("חיבור TCP", "פתיחת ערוץ לשרת"),
            ("החלפת מפתחות ציבוריים", "שני הצדדים"),
            ("אימות תעודה", "וידוא מול CA"),
            ("אימות משתמש", "מוצפן RSA"),
            ("קבלת תמונות", "RSA chunked — איטי"),
        ],
    },
}


class ClientApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🔒 לקוח תקשורת מאובטחת")
        self.root.geometry("1040x820")
        self.root.configure(bg=C.BG)
        self.root.minsize(960, 760)

        self.mode = tk.StringVar(value="hybrid")
        self.aes_bits = tk.IntVar(value=128)
        self.photo_refs = []
        self.mode_cards = {}
        self.stepper = None

        self._build_ui()

    # ═══════════════════════ UI ═══════════════════════
    def _build_ui(self):
        # ── Header ──
        header = tk.Frame(self.root, bg=C.SURFACE2, height=70)
        header.pack(fill="x")
        header.pack_propagate(False)
        hpad = tk.Frame(header, bg=C.SURFACE2)
        hpad.pack(fill="both", expand=True, padx=20, pady=12)
        tk.Label(hpad, text="🔒 לקוח תקשורת מאובטחת", font=F.TITLE,
                 fg=C.TEXT, bg=C.SURFACE2).pack(side="left")
        self.badge = StatusBadge(hpad, bg=C.SURFACE2)
        self.badge.pack(side="right")
        self.badge.set("מנותק", C.MUTED)

        # ── גוף ראשי: שמאל (הגדרות+stepper) | ימין (לוג+תמונות) ──
        body = tk.Frame(self.root, bg=C.BG)
        body.pack(fill="both", expand=True, padx=16, pady=12)

        left = tk.Frame(body, bg=C.BG, width=380)
        left.pack(side="left", fill="y", padx=(0, 8))
        left.pack_propagate(False)

        right = tk.Frame(body, bg=C.BG)
        right.pack(side="right", fill="both", expand=True, padx=(8, 0))

        self._build_left(left)
        self._build_right(right)

    def _build_left(self, parent):
        # כרטיס הגדרות
        cfg = make_card(parent)
        cfg.pack(fill="x", pady=(0, 10))
        cfgp = tk.Frame(cfg, bg=C.SURFACE)
        cfgp.pack(fill="x", padx=14, pady=12)

        section_label(cfgp, "🔐  מצב הצפנה", accent=C.TEXT, bg=C.SURFACE).pack(anchor="w", pady=(0, 8))

        for mid, info in MODES.items():
            card = ModeCard(cfgp, mid, info["icon"], info["name"],
                            info["desc"], info["accent"], self._select_mode)
            card.pack(fill="x", pady=4)
            self.mode_cards[mid] = card

        # גודל AES
        self.aes_frame = tk.Frame(cfgp, bg=C.SURFACE)
        self.aes_frame.pack(fill="x", pady=(12, 0))
        tk.Label(self.aes_frame, text="🔑 גודל מפתח AES:", font=F.SMALL,
                 fg=C.SUBTEXT, bg=C.SURFACE).pack(side="left")
        for val, lbl in [(128, "128"), (256, "256")]:
            tk.Radiobutton(self.aes_frame, text=lbl, variable=self.aes_bits,
                           value=val, font=F.SMALL, bg=C.SURFACE, fg=C.SKY,
                           selectcolor=C.ELEVATED, activebackground=C.SURFACE,
                           activeforeground=C.SKY).pack(side="left", padx=6)

        # פרטי התחברות
        creds = tk.Frame(cfgp, bg=C.SURFACE)
        creds.pack(fill="x", pady=(12, 0))

        tk.Label(creds, text="👤 שם משתמש", font=F.SMALL,
                 fg=C.SUBTEXT, bg=C.SURFACE).grid(row=0, column=0, sticky="w", pady=3)
        self.entry_user = tk.Entry(creds, font=F.BODY, bg=C.ELEVATED, fg=C.TEXT,
                                   insertbackground=C.TEXT, relief="flat", width=22)
        self.entry_user.insert(0, "admin")
        self.entry_user.grid(row=0, column=1, sticky="w", padx=8, pady=3, ipady=3)

        tk.Label(creds, text="🔑 סיסמה", font=F.SMALL,
                 fg=C.SUBTEXT, bg=C.SURFACE).grid(row=1, column=0, sticky="w", pady=3)
        self.entry_pass = tk.Entry(creds, font=F.BODY, bg=C.ELEVATED, fg=C.TEXT,
                                   show="●", insertbackground=C.TEXT, relief="flat", width=22)
        self.entry_pass.insert(0, "1234")
        self.entry_pass.grid(row=1, column=1, sticky="w", padx=8, pady=3, ipady=3)

        self.btn_connect = make_button(cfgp, "🔗  התחבר לשרת",
                                       self.start_connection, accent=C.GREEN)
        self.btn_connect.pack(fill="x", pady=(14, 0))

        # כרטיס Stepper
        self.step_card = make_card(parent)
        self.step_card.pack(fill="both", expand=True)
        sp = tk.Frame(self.step_card, bg=C.SURFACE)
        sp.pack(fill="both", expand=True, padx=14, pady=12)
        section_label(sp, "📊  שלבי הפרוטוקול", accent=C.TEXT, bg=C.SURFACE).pack(anchor="w", pady=(0, 10))
        self.stepper_holder = tk.Frame(sp, bg=C.SURFACE)
        self.stepper_holder.pack(fill="both", expand=True, anchor="w")

        self._select_mode("hybrid")  # ברירת מחדל

    def _build_right(self, parent):
        # לוג
        log_card = make_card(parent)
        log_card.pack(fill="both", expand=True, pady=(0, 10))
        lh = tk.Frame(log_card, bg=C.SURFACE)
        lh.pack(fill="x", padx=14, pady=(12, 4))
        section_label(lh, "📋  לוג פרוטוקול", accent=C.GREEN, bg=C.SURFACE).pack(side="left")

        self.log_area = scrolledtext.ScrolledText(
            log_card, font=F.MONO_SM, bg=C.SURFACE, fg=C.TEXT,
            relief="flat", bd=0, wrap="word", insertbackground=C.TEXT,
            padx=12, pady=4, height=14
        )
        self.log_area.pack(fill="both", expand=True, padx=10, pady=(0, 12))
        for name, color in [("SKY", C.SKY), ("GREEN", C.GREEN), ("RED", C.RED),
                            ("YELLOW", C.YELLOW), ("PURPLE", C.PURPLE),
                            ("SUBTEXT", C.SUBTEXT), ("MUTED", C.MUTED), ("PEACH", C.PEACH)]:
            self.log_area.tag_config(name, foreground=color)

        # גלריית תמונות
        img_card = make_card(parent)
        img_card.pack(fill="x")
        ih = tk.Frame(img_card, bg=C.SURFACE)
        ih.pack(fill="x", padx=14, pady=(12, 4))
        section_label(ih, "🖼️  תמונות שהתקבלו", accent=C.GREEN, bg=C.SURFACE).pack(side="left")
        self.img_strip = tk.Frame(img_card, bg=C.SURFACE, height=130)
        self.img_strip.pack(fill="x", padx=14, pady=(0, 12))
        self.img_strip.pack_propagate(False)

    # ═══════════════════════ Logic ═══════════════════════
    def _select_mode(self, mode_id):
        self.mode.set(mode_id)
        for mid, card in self.mode_cards.items():
            card.set_selected(mid == mode_id)
        # הצג/הסתר בחירת AES
        if MODES[mode_id]["uses_aes"]:
            self.aes_frame.pack(fill="x", pady=(12, 0))
        else:
            self.aes_frame.pack_forget()
        # בנה מחדש את ה-Stepper בהתאם למצב
        self._rebuild_stepper(mode_id)

    def _rebuild_stepper(self, mode_id):
        if self.stepper:
            self.stepper.destroy()
        self.stepper = Stepper(self.stepper_holder, MODES[mode_id]["steps"])
        self.stepper.pack(fill="both", expand=True, anchor="w")

    def _step(self, idx, state):
        self.root.after(0, lambda: self.stepper.set_state(idx, state))

    def log(self, msg, color=C.TEXT):
        tag = {C.SKY: "SKY", C.GREEN: "GREEN", C.RED: "RED", C.YELLOW: "YELLOW",
               C.PURPLE: "PURPLE", C.SUBTEXT: "SUBTEXT", C.MUTED: "MUTED",
               C.PEACH: "PEACH"}.get(color, None)

        def _w():
            if tag:
                self.log_area.insert(tk.END, msg + "\n", tag)
            else:
                self.log_area.insert(tk.END, msg + "\n")
            self.log_area.see(tk.END)
        self.root.after(0, _w)

    def show_image(self, img_bytes):
        def _s():
            img = Image.open(io.BytesIO(img_bytes))
            img.thumbnail((150, 110))
            photo = ImageTk.PhotoImage(img)
            self.photo_refs.append(photo)
            tk.Label(self.img_strip, image=photo, bg=C.SURFACE,
                     bd=1, relief="solid").pack(side="left", padx=5, pady=4)
        self.root.after(0, _s)

    def _status(self, text, color):
        self.root.after(0, lambda: self.badge.set(text, color))

    def start_connection(self):
        u, p = self.entry_user.get().strip(), self.entry_pass.get().strip()
        if not u or not p:
            messagebox.showerror("שגיאה", "יש למלא שם משתמש וסיסמה")
            return
        self.btn_connect.config(state="disabled", text="מתחבר...", bg=C.ELEVATED, fg=C.SUBTEXT)
        self.log_area.delete("1.0", tk.END)
        for w in self.img_strip.winfo_children():
            w.destroy()
        self.photo_refs.clear()
        self.stepper.reset()
        threading.Thread(target=self._run, args=(u, p), daemon=True).start()

    def _run(self, username, password):
        mode = self.mode.get()
        try:
            self._status("מתחבר...", C.YELLOW)
            self.log(f"🚀 פרוטוקול תקשורת מאובטחת", C.BLUE)
            self.log(f"   מצב: {MODES[mode]['icon']} {MODES[mode]['name']}", C.YELLOW)
            self.log("─" * 44, C.MUTED)

            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._step(0, Stepper.ACTIVE)
            sock.connect((HOST, PORT))
            self.log(f"✓ חיבור ל-{HOST}:{PORT} הצליח", C.GREEN)
            self._step(0, Stepper.DONE)

            cu.send_msg(sock, mode.encode())

            if mode == "hybrid":
                ok = self._hybrid(sock, username, password)
            elif mode == "aes_only":
                ok = self._aes_only(sock, username, password)
            else:
                ok = self._rsa_only(sock, username, password)

            if ok:
                self._status("מחובר ✓", C.GREEN)
                self.log("\n🎉 הפרוטוקול הושלם בהצלחה!", C.GREEN)
            else:
                self._status("נכשל", C.RED)
            sock.close()

        except ConnectionRefusedError:
            self.log("❌ לא ניתן להתחבר. האם השרת פועל?", C.RED)
            self._status("שגיאת חיבור", C.RED)
        except Exception as e:
            self.log(f"❌ שגיאה: {e}", C.RED)
            self._status("שגיאה", C.RED)
        finally:
            self.root.after(0, lambda: self.btn_connect.config(
                state="normal", text="🔗  התחבר לשרת", bg=C.GREEN, fg=C.BG))

    # ── מצב היברידי ──
    def _hybrid(self, sock, username, password):
        self._step(1, Stepper.ACTIVE)
        ca_pub = cu.pem_to_public_key(cu.recv_msg(sock).decode())
        self.log("✓ מפתח ציבורי CA התקבל", C.GREEN)
        self._step(1, Stepper.DONE)

        self._step(2, Stepper.ACTIVE)
        cert = json.loads(cu.recv_msg(sock).decode())
        self.log(f"✓ תעודה התקבלה: {cert['server_name']}", C.GREEN)
        self._step(2, Stepper.DONE)

        self._step(3, Stepper.ACTIVE)
        if not cu.verify_certificate(cert, ca_pub):
            self.log("❌ אימות תעודה נכשל!", C.RED)
            self._step(3, Stepper.FAIL)
            return False
        self.log("✓ חתימת התעודה אומתה!", C.GREEN)
        self._step(3, Stepper.DONE)

        server_pub = cu.pem_to_public_key(cert["public_key"])
        self._step(4, Stepper.ACTIVE)
        aes_key = os.urandom(self.aes_bits.get() // 8)
        self.log(f"✓ מפתח AES-{self.aes_bits.get()} נוצר", C.GREEN)
        self._step(4, Stepper.DONE)

        self._step(5, Stepper.ACTIVE)
        cu.send_msg(sock, cu.rsa_encrypt(server_pub, aes_key))
        self.log("✓ מפתח AES נשלח מוצפן ב-RSA", C.GREEN)
        self._step(5, Stepper.DONE)

        self._step(6, Stepper.ACTIVE)
        cu.send_msg(sock, cu.aes_encrypt(aes_key, f"{username}:{password}".encode()))
        if cu.aes_decrypt(aes_key, cu.recv_msg(sock)) != b"AUTH_OK":
            self.log("❌ אימות נכשל - פרטים שגויים", C.RED)
            self._step(6, Stepper.FAIL)
            return False
        self.log("✓ אימות משתמש הצליח", C.GREEN)
        self._step(6, Stepper.DONE)

        self._step(7, Stepper.ACTIVE)
        self._recv_images_aes(sock, aes_key)
        self._step(7, Stepper.DONE)
        return True

    # ── מצב AES בלבד ──
    def _aes_only(self, sock, username, password):
        self._step(1, Stepper.ACTIVE)
        bits = self.aes_bits.get()
        key = cu.derive_key_from_password(username, password, bits // 8)
        cu.send_msg(sock, str(bits).encode())
        cu.send_msg(sock, username.encode())
        self.log(f"✓ מפתח AES-{bits} נגזר מהסיסמה", C.GREEN)
        self._step(1, Stepper.DONE)

        self._step(2, Stepper.ACTIVE)
        cu.send_msg(sock, cu.aes_encrypt(key, f"{username}:{password}".encode()))
        if cu.aes_decrypt(key, cu.recv_msg(sock)) != b"AUTH_OK":
            self.log("❌ אימות נכשל", C.RED)
            self._step(2, Stepper.FAIL)
            return False
        self.log("✓ אימות משתמש הצליח", C.GREEN)
        self._step(2, Stepper.DONE)

        self._step(3, Stepper.ACTIVE)
        self._recv_images_aes(sock, key)
        self._step(3, Stepper.DONE)
        return True

    # ── מצב RSA בלבד ──
    def _rsa_only(self, sock, username, password):
        self._step(1, Stepper.ACTIVE)
        cli_priv, cli_pub = cu.generate_rsa_keypair()
        cu.send_msg(sock, cu.public_key_to_pem(cli_pub).encode())
        ca_pub = cu.pem_to_public_key(cu.recv_msg(sock).decode())
        cert = json.loads(cu.recv_msg(sock).decode())
        self.log("✓ מפתחות ציבוריים הוחלפו", C.GREEN)
        self._step(1, Stepper.DONE)

        self._step(2, Stepper.ACTIVE)
        if not cu.verify_certificate(cert, ca_pub):
            self.log("❌ אימות תעודה נכשל!", C.RED)
            self._step(2, Stepper.FAIL)
            return False
        server_pub = cu.pem_to_public_key(cert["public_key"])
        self.log("✓ תעודת השרת אומתה", C.GREEN)
        self._step(2, Stepper.DONE)

        self._step(3, Stepper.ACTIVE)
        cu.send_msg(sock, cu.rsa_encrypt(server_pub, f"{username}:{password}".encode()))
        if cu.rsa_decrypt(cli_priv, cu.recv_msg(sock)) != b"AUTH_OK":
            self.log("❌ אימות נכשל", C.RED)
            self._step(3, Stepper.FAIL)
            return False
        self.log("✓ אימות משתמש הצליח", C.GREEN)
        self._step(3, Stepper.DONE)

        self._step(4, Stepper.ACTIVE)
        self.log("⏳ מקבל תמונות (RSA איטי...)", C.PEACH)
        self._recv_images_rsa(sock, cli_priv)
        self._step(4, Stepper.DONE)
        return True

    # ── קבלת תמונות ──
    def _recv_images_aes(self, sock, key):
        n = 0
        while True:
            plain = cu.aes_decrypt(key, cu.recv_msg(sock))
            if plain == b"DONE":
                break
            n += 1
            self.log(f"🖼️  תמונה {n} ({len(plain):,} bytes)", C.SUBTEXT)
            self.show_image(plain)
        self.log(f"✓ {n} תמונות התקבלו", C.GREEN)

    def _recv_images_rsa(self, sock, priv):
        n = 0
        while True:
            plain = cu.rsa_decrypt_large(priv, cu.recv_msg(sock))
            if plain == b"DONE":
                break
            n += 1
            self.log(f"🖼️  תמונה {n} ({len(plain):,} bytes)", C.SUBTEXT)
            self.show_image(plain)
        self.log(f"✓ {n} תמונות התקבלו", C.GREEN)


if __name__ == "__main__":
    root = tk.Tk()
    ClientApp(root)
    fix_macos_render(root)
    root.mainloop()
