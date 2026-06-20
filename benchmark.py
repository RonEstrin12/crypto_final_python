"""
benchmark.py - מדידת ביצועים והשוואה ויזואלית בין מצבי ההצפנה
מפיק גרף דו-פאנלי:
  (1) זמן כולל לכל מצב (handshake + transfer) על תמונות הפרויקט
  (2) scaling: איך AES מול RSA מתנהגים ככל שהמידע גדל

הרצה:  python benchmark.py
פלט:   benchmark_chart.png
"""

import os
import json
import time
import socket
import threading
import statistics

import crypto_utils as cu

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.ticker import FuncFormatter

# הגרף מוצג כולו באנגלית בכוונה: matplotlib לא תומך ב-RTL בשום מערכת
# הפעלה, ותלות בספריית bidi חיצונית עלולה להציג עברית הפוכה אם היא
# חסרה/לא תקינה. אנגלית מבטיחה גרף תקין בכל מחשב, וגם נראית מקצועית
# יותר לדוח/הצגה. פלט הקונסולה (print) נשאר בעברית.

# ── עיצוב תואם לאפליקציה (Catppuccin Mocha) ──
BG       = "#11111b"
SURFACE  = "#181825"
TEXT     = "#cdd6f4"
SUBTEXT  = "#a6adc8"
GRID     = "#313244"
BLUE     = "#89b4fa"
GREEN    = "#a6e3a1"
PEACH    = "#fab387"
RED      = "#f38ba8"
YELLOW   = "#f9e2af"

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "figure.facecolor": BG,
    "axes.facecolor": SURFACE,
    "savefig.facecolor": BG,
})

HOST, PORT = "localhost", 9996
VALID = {"admin": "1234"}
IMGS = ["img1.png", "img2.png", "img3.png"]


# ═══════════════════════════════════════════════
#  שרת מדידה (לוגיקה בלבד)
# ═══════════════════════════════════════════════
ca_priv, ca_pub = cu.generate_rsa_keypair()
srv_priv, srv_pub = cu.generate_rsa_keypair()
cert = cu.build_certificate("MySecureServer", srv_pub, "MyFakeCA", ca_priv)


def _server_handle(conn):
    mode = cu.recv_msg(conn).decode()
    if mode == "hybrid":
        cu.send_msg(conn, cu.public_key_to_pem(ca_pub).encode())
        cu.send_msg(conn, json.dumps(cert).encode())
        k = cu.rsa_decrypt(srv_priv, cu.recv_msg(conn))
        cu.aes_decrypt(k, cu.recv_msg(conn))
        cu.send_msg(conn, cu.aes_encrypt(k, b"AUTH_OK"))
        for f in IMGS:
            cu.send_msg(conn, cu.aes_encrypt(k, open(f, "rb").read()))
        cu.send_msg(conn, cu.aes_encrypt(k, b"DONE"))
    elif mode == "aes_only":
        bits = int(cu.recv_msg(conn).decode())
        u = cu.recv_msg(conn).decode()
        key = cu.derive_key_from_password(u, VALID[u], bits // 8)
        cu.aes_decrypt(key, cu.recv_msg(conn))
        cu.send_msg(conn, cu.aes_encrypt(key, b"AUTH_OK"))
        for f in IMGS:
            cu.send_msg(conn, cu.aes_encrypt(key, open(f, "rb").read()))
        cu.send_msg(conn, cu.aes_encrypt(key, b"DONE"))
    elif mode == "rsa_only":
        cli_pub = cu.pem_to_public_key(cu.recv_msg(conn).decode())
        cu.send_msg(conn, cu.public_key_to_pem(ca_pub).encode())
        cu.send_msg(conn, json.dumps(cert).encode())
        cu.rsa_decrypt(srv_priv, cu.recv_msg(conn))
        cu.send_msg(conn, cu.rsa_encrypt(cli_pub, b"AUTH_OK"))
        for f in IMGS:
            cu.send_msg(conn, cu.rsa_encrypt_large(cli_pub, open(f, "rb").read()))
        cu.send_msg(conn, cu.rsa_encrypt_large(cli_pub, b"DONE"))
    conn.close()


def _run_server():
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((HOST, PORT))
    s.listen(5)
    while True:
        c, _ = s.accept()
        threading.Thread(target=_server_handle, args=(c,), daemon=True).start()


def _client(mode, bits=128):
    """מריץ מצב אחד ומחזיר (זמן_handshake, זמן_transfer) במילישניות"""
    s = socket.socket()
    s.connect((HOST, PORT))
    t0 = time.perf_counter()
    cu.send_msg(s, mode.encode())
    if mode == "hybrid":
        ca = cu.pem_to_public_key(cu.recv_msg(s).decode())
        ct = json.loads(cu.recv_msg(s).decode())
        cu.verify_certificate(ct, ca)
        sp = cu.pem_to_public_key(ct["public_key"])
        key = os.urandom(bits // 8)
        cu.send_msg(s, cu.rsa_encrypt(sp, key))
        cu.send_msg(s, cu.aes_encrypt(key, b"admin:1234"))
        cu.aes_decrypt(key, cu.recv_msg(s))
        t_hs = time.perf_counter()
        while cu.aes_decrypt(key, cu.recv_msg(s)) != b"DONE":
            pass
    elif mode == "aes_only":
        key = cu.derive_key_from_password("admin", "1234", bits // 8)
        cu.send_msg(s, str(bits).encode())
        cu.send_msg(s, b"admin")
        cu.send_msg(s, cu.aes_encrypt(key, b"admin:1234"))
        cu.aes_decrypt(key, cu.recv_msg(s))
        t_hs = time.perf_counter()
        while cu.aes_decrypt(key, cu.recv_msg(s)) != b"DONE":
            pass
    else:  # rsa_only
        cpriv, cpub = cu.generate_rsa_keypair()
        cu.send_msg(s, cu.public_key_to_pem(cpub).encode())
        ca = cu.pem_to_public_key(cu.recv_msg(s).decode())
        ct = json.loads(cu.recv_msg(s).decode())
        cu.verify_certificate(ct, ca)
        sp = cu.pem_to_public_key(ct["public_key"])
        cu.send_msg(s, cu.rsa_encrypt(sp, b"admin:1234"))
        cu.rsa_decrypt(cpriv, cu.recv_msg(s))
        t_hs = time.perf_counter()
        while cu.rsa_decrypt_large(cpriv, cu.recv_msg(s)) != b"DONE":
            pass
    t_end = time.perf_counter()
    s.close()
    return (t_hs - t0) * 1000, (t_end - t_hs) * 1000


# ═══════════════════════════════════════════════
#  מדידות
# ═══════════════════════════════════════════════
def measure_modes(n=15):
    print("📊 מודד את שלושת המצבים...")
    res = {}
    for mode in ["hybrid", "aes_only", "rsa_only"]:
        hs, tx = [], []
        for _ in range(n):
            h, t = _client(mode)
            hs.append(h)
            tx.append(t)
        res[mode] = (statistics.median(hs), statistics.median(tx))
        print(f"   {mode:10s}: handshake={res[mode][0]:6.1f}ms  transfer={res[mode][1]:7.1f}ms")
    return res


def measure_scaling():
    print("📈 מודד scaling (AES מול RSA)...")
    priv, pub = cu.generate_rsa_keypair()
    key = os.urandom(32)
    sizes = [1, 5, 10, 25, 50, 100, 250, 500]
    aes, rsa = [], []
    for kb in sizes:
        data = os.urandom(kb * 1024)
        runs = []
        for _ in range(5):
            t = time.perf_counter()
            cu.aes_decrypt(key, cu.aes_encrypt(key, data))
            runs.append((time.perf_counter() - t) * 1000)
        aes.append(statistics.median(runs))
        runs = []
        for _ in range(3 if kb <= 100 else 1):
            t = time.perf_counter()
            cu.rsa_decrypt_large(priv, cu.rsa_encrypt_large(pub, data))
            runs.append((time.perf_counter() - t) * 1000)
        rsa.append(statistics.median(runs))
        print(f"   {kb:4d}KB: AES={aes[-1]:7.2f}ms  RSA={rsa[-1]:9.2f}ms")
    return sizes, aes, rsa


# ═══════════════════════════════════════════════
#  גרף
# ═══════════════════════════════════════════════
def make_chart(modes, scaling):
    sizes, aes, rsa = scaling
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14, 6))
    fig.suptitle("Encryption Modes — Performance Comparison",
                 color=TEXT, fontsize=18, fontweight="bold", y=0.98)

    # ── פאנל 1: 3 המצבים (handshake + transfer מוערמים) ──
    labels = ["Hybrid\n(RSA+AES)", "AES only", "RSA only"]
    keys = ["hybrid", "aes_only", "rsa_only"]
    handshake = [modes[k][0] for k in keys]
    transfer = [modes[k][1] for k in keys]
    colors = [BLUE, GREEN, PEACH]
    x = range(3)

    b1 = ax1.bar(x, handshake, color=colors, width=0.55,
                 label="Key exchange", edgecolor=BG, linewidth=1)
    b2 = ax1.bar(x, transfer, bottom=handshake, color=colors, width=0.55,
                 alpha=0.5, hatch="//", edgecolor=BG, linewidth=1,
                 label="Image transfer")

    for i, k in enumerate(keys):
        total = modes[k][0] + modes[k][1]
        ax1.text(i, total + max(handshake) * 0.03, f"{total:.0f}ms",
                 ha="center", color=TEXT, fontsize=12, fontweight="bold")

    ax1.set_xticks(list(x))
    ax1.set_xticklabels(labels, color=SUBTEXT, fontsize=11)
    ax1.set_ylabel("Time (ms)", color=SUBTEXT, fontsize=12)
    ax1.set_title("Total time on project images", color=TEXT, fontsize=13, pad=12)
    ax1.legend(facecolor=SURFACE, edgecolor=GRID, labelcolor=SUBTEXT, loc="upper center")
    ax1.grid(axis="y", color=GRID, alpha=0.4, linewidth=0.6)
    ax1.set_axisbelow(True)
    for sp in ax1.spines.values():
        sp.set_color(GRID)
    ax1.tick_params(colors=SUBTEXT)

    # ── פאנל 2: scaling (log scale) ──
    ax2.plot(sizes, aes, "-o", color=GREEN, linewidth=2.5, markersize=7,
             label="AES (symmetric)")
    ax2.plot(sizes, rsa, "-o", color=PEACH, linewidth=2.5, markersize=7,
             label="RSA (asymmetric, chunked)")
    ax2.fill_between(sizes, aes, rsa, color=RED, alpha=0.08)

    ax2.set_yscale("log")
    ax2.set_xlabel("Data size (KB)", color=SUBTEXT, fontsize=12)
    ax2.set_ylabel("Encrypt+decrypt time (ms, log scale)", color=SUBTEXT, fontsize=11)
    ax2.set_title("How time grows with data size", color=TEXT, fontsize=13, pad=12)
    ax2.legend(facecolor=SURFACE, edgecolor=GRID, labelcolor=SUBTEXT, loc="upper left")
    ax2.grid(True, color=GRID, alpha=0.4, linewidth=0.6, which="both")
    ax2.set_axisbelow(True)
    for sp in ax2.spines.values():
        sp.set_color(GRID)
    ax2.tick_params(colors=SUBTEXT)
    ax2.yaxis.set_major_formatter(FuncFormatter(lambda v, _: f"{v:g}"))

    # הערה על הפער
    ratio = rsa[-1] / aes[-1]
    ax2.annotate(f"{ratio:.0f}x slower!",
                 xy=(sizes[-1], rsa[-1]), xytext=(sizes[-3], rsa[-1] * 1.4),
                 color=RED, fontsize=12, fontweight="bold",
                 ha="center",
                 arrowprops=dict(arrowstyle="->", color=RED, lw=1.5))

    plt.tight_layout(rect=[0, 0, 1, 0.95])
    plt.savefig("benchmark_chart.png", dpi=150, bbox_inches="tight")
    print("\n✅ הגרף נשמר: benchmark_chart.png")


if __name__ == "__main__":
    # ודא שתמונות קיימות
    if not all(os.path.exists(f) for f in IMGS):
        from PIL import Image, ImageDraw
        cols = [("img1.png", "#f38ba8"), ("img2.png", "#a6e3a1"), ("img3.png", "#89b4fa")]
        for fn, col in cols:
            if not os.path.exists(fn):
                im = Image.new("RGB", (320, 200), col)
                im.save(fn)

    threading.Thread(target=_run_server, daemon=True).start()
    time.sleep(0.5)

    modes = measure_modes()
    scaling = measure_scaling()
    make_chart(modes, scaling)