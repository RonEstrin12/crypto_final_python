"""
server.py - שרת תקשורת מאובטחת עם GUI מקצועי
תומך ב-3 מצבי הצפנה: Hybrid (RSA+AES) | AES בלבד | RSA בלבד
"""

import json
import os
import socket
import threading
import tkinter as tk
from tkinter import scrolledtext
from PIL import Image, ImageDraw

import crypto_utils as cu
from gui_theme import C, F, StatusBadge, make_button, make_card, section_label, fix_macos_render

# ─────────────────────────────────────────────
#  הגדרות
# ─────────────────────────────────────────────
HOST = "localhost"
PORT = 9999
VALID_USERS = {"admin": "1234"}
IMAGE_FILES = ["img1.png", "img2.png", "img3.png"]


# ─────────────────────────────────────────────
#  יצירת תמונות placeholder אם לא קיימות
# ─────────────────────────────────────────────
def ensure_images():
    colors = [("img1.png", "#f38ba8", "Image 1"),
              ("img2.png", "#a6e3a1", "Image 2"),
              ("img3.png", "#89b4fa", "Image 3")]
    for filename, color, label in colors:
        if not os.path.exists(filename):
            img = Image.new("RGB", (320, 200), color=color)
            draw = ImageDraw.Draw(img)
            draw.text((120, 92), label, fill="white")
            img.save(filename)


# ─────────────────────────────────────────────
#  לוגיקת השרת
# ─────────────────────────────────────────────
class ServerLogic:
    def __init__(self, log_fn, status_fn):
        self.log = log_fn
        self.set_status = status_fn
        self.ca_private_key = None
        self.ca_public_key = None
        self.server_private_key = None
        self.server_public_key = None
        self.certificate = None

    def setup_keys_and_cert(self):
        # ── מפתחות CA: טען מהדיסק אם קיימים, אחרת צור ושמור ──
        if os.path.exists("ca_private.pem") and os.path.exists("ca_public.pem"):
            self.log("🔑 נמצאו מפתחות CA קיימים על הדיסק - טוען...", C.SKY)
            with open("ca_private.pem") as f:
                self.ca_private_key = cu.pem_to_private_key(f.read())
            with open("ca_public.pem") as f:
                self.ca_public_key = cu.pem_to_public_key(f.read())
            self.log("   ✓ מפתחות CA נטענו (אותה זהות כמו בהרצות קודמות)", C.GREEN)
        else:
            self.log("🔑 לא נמצאו מפתחות CA - מייצר זוג חדש...", C.SKY)
            self.ca_private_key, self.ca_public_key = cu.generate_rsa_keypair()
            with open("ca_private.pem", "w") as f:
                f.write(cu.private_key_to_pem(self.ca_private_key))
            with open("ca_public.pem", "w") as f:
                f.write(cu.public_key_to_pem(self.ca_public_key))
            self.log("   ✓ מפתחות CA נוצרו ונשמרו לדיסק (2048 ביט)", C.GREEN)

        # ── מפתחות השרת: אותה לוגיקה ──
        if os.path.exists("server_private.pem") and os.path.exists("server_public.pem"):
            self.log("🔑 נמצאו מפתחות שרת קיימים על הדיסק - טוען...", C.SKY)
            with open("server_private.pem") as f:
                self.server_private_key = cu.pem_to_private_key(f.read())
            with open("server_public.pem") as f:
                self.server_public_key = cu.pem_to_public_key(f.read())
            self.log("   ✓ מפתחות שרת נטענו", C.GREEN)
        else:
            self.log("🔑 לא נמצאו מפתחות שרת - מייצר זוג חדש...", C.SKY)
            self.server_private_key, self.server_public_key = cu.generate_rsa_keypair()
            with open("server_private.pem", "w") as f:
                f.write(cu.private_key_to_pem(self.server_private_key))
            with open("server_public.pem", "w") as f:
                f.write(cu.public_key_to_pem(self.server_public_key))
            self.log("   ✓ מפתחות שרת נוצרו ונשמרו לדיסק (2048 ביט)", C.GREEN)

        self.log("📜 בונה תעודת אישור חתומה...", C.SKY)
        self.certificate = cu.build_certificate(
            server_name="MySecureServer",
            server_public_key=self.server_public_key,
            issuer_name="MyFakeCA",
            ca_private_key=self.ca_private_key
        )
        self.log("   ✓ תעודה נחתמה דיגיטלית ע״י CA", C.GREEN)
        self.log(f"   📋 server_name: {self.certificate['server_name']}", C.SUBTEXT)
        self.log(f"   📋 issuer_name: {self.certificate['issuer_name']}", C.SUBTEXT)
        self.log(f"   📋 signature: {self.certificate['signature'][:32]}...", C.MUTED)

    def handle_client(self, conn, addr):
        self.log(f"\n{'─'*46}", C.BORDER)
        self.log(f"🔌 לקוח חדש התחבר: {addr[0]}:{addr[1]}", C.PURPLE)
        try:
            # קבלת מצב ההצפנה שהלקוח בחר
            mode = cu.recv_msg(conn).decode()
            mode_names = {"hybrid": "🔀 היברידית (RSA+AES)",
                          "aes_only": "⚡ AES בלבד",
                          "rsa_only": "🔒 RSA בלבד"}
            self.log(f"   📥 מצב הצפנה: {mode_names.get(mode, mode)}", C.YELLOW)

            if mode == "hybrid":
                self._handle_hybrid(conn)
            elif mode == "aes_only":
                self._handle_aes_only(conn)
            elif mode == "rsa_only":
                self._handle_rsa_only(conn)
            else:
                self.log(f"   ❌ מצב לא מוכר: {mode}", C.RED)

        except Exception as e:
            self.log(f"   ❌ שגיאה: {e}", C.RED)
        finally:
            conn.close()
            self.log(f"🔌 חיבור עם {addr[0]} נסגר", C.MUTED)

    # ── מצב היברידי ──
    def _handle_hybrid(self, conn):
        self.log("   📤 שולח מפתח ציבורי של CA...", C.SUBTEXT)
        cu.send_msg(conn, cu.public_key_to_pem(self.ca_public_key).encode())

        self.log("   📤 שולח תעודת אישור...", C.SUBTEXT)
        cu.send_msg(conn, json.dumps(self.certificate).encode())

        self.log("   📥 מקבל מפתח AES מוצפן ב-RSA...", C.SUBTEXT)
        enc_aes = cu.recv_msg(conn)
        aes_key = cu.rsa_decrypt(self.server_private_key, enc_aes)
        self.log(f"   ✓ מפתח AES פוענח ({len(aes_key)*8} ביט)", C.GREEN)

        creds = cu.aes_decrypt(aes_key, cu.recv_msg(conn)).decode()
        if self._auth(creds):
            cu.send_msg(conn, cu.aes_encrypt(aes_key, b"AUTH_OK"))
            self._send_images_aes(conn, aes_key)
        else:
            cu.send_msg(conn, cu.aes_encrypt(aes_key, b"AUTH_FAIL"))

    # ── מצב AES בלבד ──
    def _handle_aes_only(self, conn):
        self.log("   ⚡ מצב AES - מפתח נגזר משם משתמש+סיסמה", C.SUBTEXT)
        # קבלת גודל מפתח
        aes_bits = int(cu.recv_msg(conn).decode())
        # קבלת שם המשתמש (בטקסט פתוח, רק לזיהוי איזה מפתח לגזור)
        username = cu.recv_msg(conn).decode()
        if username not in VALID_USERS:
            self.log(f"   ❌ משתמש לא מוכר: {username}", C.RED)
            return
        # גזירת אותו מפתח כמו אצל הלקוח
        key = cu.derive_key_from_password(username, VALID_USERS[username], aes_bits // 8)

        creds = cu.aes_decrypt(key, cu.recv_msg(conn)).decode()
        if self._auth(creds):
            cu.send_msg(conn, cu.aes_encrypt(key, b"AUTH_OK"))
            self._send_images_aes(conn, key)
        else:
            cu.send_msg(conn, cu.aes_encrypt(key, b"AUTH_FAIL"))

    # ── מצב RSA בלבד ──
    def _handle_rsa_only(self, conn):
        self.log("   🔒 מצב RSA - כל התקשורת אסימטרית (איטי!)", C.PEACH)
        # קבלת המפתח הציבורי של הלקוח (לשליחת תשובות מוצפנות)
        client_pub_pem = cu.recv_msg(conn).decode()
        client_pub = cu.pem_to_public_key(client_pub_pem)

        # שליחת מפתח ציבורי של השרת (בתוך התעודה)
        self.log("   📤 שולח תעודת אישור...", C.SUBTEXT)
        cu.send_msg(conn, cu.public_key_to_pem(self.ca_public_key).encode())
        cu.send_msg(conn, json.dumps(self.certificate).encode())

        # קבלת פרטי התחברות מוצפנים ב-RSA (מפתח ציבורי של השרת)
        creds = cu.rsa_decrypt(self.server_private_key, cu.recv_msg(conn)).decode()
        if self._auth(creds):
            cu.send_msg(conn, cu.rsa_encrypt(client_pub, b"AUTH_OK"))
            self._send_images_rsa(conn, client_pub)
        else:
            cu.send_msg(conn, cu.rsa_encrypt(client_pub, b"AUTH_FAIL"))

    # ── עזרי שליחה ──
    def _auth(self, creds):
        username, password = creds.split(":", 1)
        self.log(f"   👤 בודק משתמש: {username}", C.SUBTEXT)
        if VALID_USERS.get(username) == password:
            self.log("   ✓ אימות משתמש הצליח!", C.GREEN)
            return True
        self.log("   ❌ אימות משתמש נכשל!", C.RED)
        return False

    def _send_images_aes(self, conn, key):
        self.log("   📤 שולח תמונות (מוצפנות AES)...", C.SUBTEXT)
        for f in IMAGE_FILES:
            if os.path.exists(f):
                with open(f, "rb") as fh:
                    data = fh.read()
                cu.send_msg(conn, cu.aes_encrypt(key, data))
                self.log(f"   ✓ {f} נשלחה ({len(data):,} bytes)", C.GREEN)
        cu.send_msg(conn, cu.aes_encrypt(key, b"DONE"))
        self.log("   🎉 כל התמונות נשלחו!", C.GREEN)

    def _send_images_rsa(self, conn, client_pub):
        self.log("   📤 שולח תמונות (מוצפנות RSA - chunked)...", C.PEACH)
        for f in IMAGE_FILES:
            if os.path.exists(f):
                with open(f, "rb") as fh:
                    data = fh.read()
                cu.send_msg(conn, cu.rsa_encrypt_large(client_pub, data))
                self.log(f"   ✓ {f} נשלחה ({len(data):,} bytes)", C.GREEN)
        cu.send_msg(conn, cu.rsa_encrypt_large(client_pub, b"DONE"))
        self.log("   🎉 כל התמונות נשלחו!", C.GREEN)


# ─────────────────────────────────────────────
#  GUI
# ─────────────────────────────────────────────
class ServerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 שרת תקשורת מאובטחת")
        self.root.geometry("720x640")
        self.root.configure(bg=C.BG)
        self.root.minsize(640, 560)

        self._build_ui()
        self.logic = ServerLogic(self.log, self._set_status)

    def _build_ui(self):
        # ── Header ──
        header = tk.Frame(self.root, bg=C.SURFACE2, height=70)
        header.pack(fill="x")
        header.pack_propagate(False)

        hpad = tk.Frame(header, bg=C.SURFACE2)
        hpad.pack(fill="both", expand=True, padx=20, pady=12)

        tk.Label(hpad, text="🔐 שרת תקשורת מאובטחת", font=F.TITLE,
                 fg=C.TEXT, bg=C.SURFACE2).pack(side="left")

        self.badge = StatusBadge(hpad, bg=C.SURFACE2)
        self.badge.pack(side="right")

        # ── סרגל פעולות ──
        toolbar = tk.Frame(self.root, bg=C.BG)
        toolbar.pack(fill="x", padx=20, pady=(14, 6))

        self.btn_start = make_button(toolbar, "▶  הפעל שרת",
                                     self.start_server, accent=C.BLUE)
        self.btn_start.pack(side="left")

        tk.Label(toolbar, text=f"📡 {HOST}:{PORT}", font=F.SMALL,
                 fg=C.MUTED, bg=C.BG).pack(side="left", padx=14)

        tk.Label(toolbar, text="👤 admin / 1234", font=F.SMALL,
                 fg=C.MUTED, bg=C.BG).pack(side="right")

        # ── לוג ──
        log_card = make_card(self.root)
        log_card.pack(fill="both", expand=True, padx=20, pady=(8, 18))

        lhead = tk.Frame(log_card, bg=C.SURFACE)
        lhead.pack(fill="x", padx=14, pady=(12, 4))
        section_label(lhead, "📋  לוג פעילות בזמן אמת",
                      accent=C.GREEN, bg=C.SURFACE).pack(side="left")

        self.log_area = scrolledtext.ScrolledText(
            log_card, font=F.MONO, bg=C.SURFACE, fg=C.TEXT,
            relief="flat", bd=0, wrap="word", insertbackground=C.TEXT,
            padx=14, pady=6
        )
        self.log_area.pack(fill="both", expand=True, padx=10, pady=(0, 12))

        # תגיות צבע ללוג
        for name, color in [("SKY", C.SKY), ("GREEN", C.GREEN), ("RED", C.RED),
                            ("YELLOW", C.YELLOW), ("PURPLE", C.PURPLE),
                            ("SUBTEXT", C.SUBTEXT), ("MUTED", C.MUTED),
                            ("BORDER", C.BORDER), ("PEACH", C.PEACH)]:
            self.log_area.tag_config(name, foreground=color)

        self._set_status("שרת לא פעיל", C.MUTED)

    def _set_status(self, text, color):
        self.root.after(0, lambda: self.badge.set(text, color))

    def log(self, msg, color=C.TEXT):
        tag = {C.SKY: "SKY", C.GREEN: "GREEN", C.RED: "RED", C.YELLOW: "YELLOW",
               C.PURPLE: "PURPLE", C.SUBTEXT: "SUBTEXT", C.MUTED: "MUTED",
               C.BORDER: "BORDER", C.PEACH: "PEACH"}.get(color, None)

        def _write():
            if tag:
                self.log_area.insert(tk.END, msg + "\n", tag)
            else:
                self.log_area.insert(tk.END, msg + "\n")
            self.log_area.see(tk.END)
        self.root.after(0, _write)

    def start_server(self):
        self.btn_start.config(state="disabled", text="● שרת פועל",
                              bg=C.ELEVATED, fg=C.SUBTEXT)
        self._set_status("שרת פעיל", C.GREEN)
        threading.Thread(target=self._run_server, daemon=True).start()

    def _run_server(self):
        ensure_images()
        self.log("🚀 מפעיל שרת...\n", C.BLUE)
        self.logic.setup_keys_and_cert()
        self.log(f"\n👂 מאזין על {HOST}:{PORT}...", C.SKY)

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as ss:
            ss.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            ss.bind((HOST, PORT))
            ss.listen(5)
            while True:
                conn, addr = ss.accept()
                threading.Thread(target=self.logic.handle_client,
                                 args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    root = tk.Tk()
    ServerApp(root)
    fix_macos_render(root)
    root.mainloop()
