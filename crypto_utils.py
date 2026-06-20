"""
crypto_utils.py - פונקציות עזר קריפטוגרפיות משותפות לשרת וללקוח
"""

import os
import json
import base64
import struct

from cryptography.hazmat.primitives import hashes, serialization, padding as asym_padding
from cryptography.hazmat.primitives.asymmetric import rsa, padding as rsa_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# ─────────────────────────────────────────────
#  RSA
# ─────────────────────────────────────────────

def generate_rsa_keypair(key_size=2048):
    """מייצר זוג מפתחות RSA (פרטי + ציבורי)"""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=key_size,
        backend=default_backend()
    )
    public_key = private_key.public_key()
    return private_key, public_key


def public_key_to_pem(public_key) -> str:
    """ממיר מפתח ציבורי ל-PEM string"""
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()


def pem_to_public_key(pem: str):
    """ממיר PEM string חזרה למפתח ציבורי"""
    return serialization.load_pem_public_key(pem.encode(), backend=default_backend())


def private_key_to_pem(private_key) -> str:
    """
    ממיר מפתח פרטי ל-PEM string (לצורך שמירה לדיסק).
    בלי הצפנה נוספת (NoEncryption) - בפרודקשן אמיתי יש להגן על קובץ
    זה בסיסמה. כאן מדובר ב-CA פיקטיבי לצרכי תרגיל בלבד.
    """
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()
    ).decode()


def pem_to_private_key(pem: str):
    """ממיר PEM string חזרה למפתח פרטי"""
    return serialization.load_pem_private_key(
        pem.encode(), password=None, backend=default_backend()
    )


def rsa_encrypt(public_key, data: bytes) -> bytes:
    """מצפין נתונים באמצעות מפתח ציבורי RSA (OAEP)"""
    return public_key.encrypt(
        data,
        rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


def rsa_decrypt(private_key, ciphertext: bytes) -> bytes:
    """מפענח נתונים באמצעות מפתח פרטי RSA (OAEP)"""
    return private_key.decrypt(
        ciphertext,
        rsa_padding.OAEP(
            mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )


# ─────────────────────────────────────────────
#  חתימה דיגיטלית (CA)
# ─────────────────────────────────────────────

def sign_data(private_key, data: bytes) -> bytes:
    """חותם על נתונים עם מפתח פרטי RSA (PKCS1v15 + SHA-256)"""
    return private_key.sign(
        data,
        rsa_padding.PKCS1v15(),
        hashes.SHA256()
    )


def verify_signature(public_key, data: bytes, signature: bytes) -> bool:
    """מאמת חתימה דיגיטלית עם מפתח ציבורי"""
    try:
        public_key.verify(
            signature,
            data,
            rsa_padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


# ─────────────────────────────────────────────
#  תעודת אישור (Certificate)
# ─────────────────────────────────────────────

def build_certificate(server_name: str, server_public_key, issuer_name: str, ca_private_key) -> dict:
    """
    בונה תעודת אישור ומוסיף חתימה דיגיטלית של ה-CA.
    
    מבנה התעודה:
      { server_name, public_key (PEM), issuer_name, signature (base64) }
    """
    # שדות התעודה ללא חתימה
    cert_data = {
        "server_name": server_name,
        "public_key": public_key_to_pem(server_public_key),
        "issuer_name": issuer_name
    }

    # מייצרים מחרוזת אחידה לחתימה (ממויינת לפי מפתח)
    data_to_sign = json.dumps(cert_data, sort_keys=True).encode()

    # חתימה דיגיטלית של ה-CA
    signature = sign_data(ca_private_key, data_to_sign)

    # מוסיפים את החתימה לתעודה
    cert_data["signature"] = base64.b64encode(signature).decode()
    return cert_data


def verify_certificate(cert_dict: dict, ca_public_key) -> bool:
    """
    מאמת תעודת אישור:
    1. שולף את החתימה
    2. מחשב hash על יתר השדות
    3. מאמת חתימה עם מפתח ציבורי של CA
    """
    # שולפים את החתימה ושומרים בצד
    cert_copy = dict(cert_dict)
    signature_b64 = cert_copy.pop("signature")
    signature = base64.b64decode(signature_b64)

    # מחשבים את אותה מחרוזת שנחתמה
    data_to_verify = json.dumps(cert_copy, sort_keys=True).encode()

    return verify_signature(ca_public_key, data_to_verify, signature)


# ─────────────────────────────────────────────
#  AES-CBC
# ─────────────────────────────────────────────

def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    מצפין עם AES-CBC.
    מחזיר: IV (16 bytes) + ciphertext (עם PKCS7 padding)
    """
    iv = os.urandom(16)
    padder = asym_padding.PKCS7(128).padder()  # 128 bit = 16 byte block
    padded = padder.update(plaintext) + padder.finalize()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()

    return iv + ciphertext


def aes_decrypt(key: bytes, data: bytes) -> bytes:
    """
    מפענח AES-CBC.
    מצפה: IV (16 bytes) + ciphertext
    """
    iv = data[:16]
    ciphertext = data[16:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = asym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# ─────────────────────────────────────────────
#  שליחה / קבלה עם length-prefix (4 bytes)
# ─────────────────────────────────────────────

def send_msg(sock, data: bytes):
    """שולח הודעה עם 4-byte big-endian length prefix"""
    length = struct.pack(">I", len(data))
    sock.sendall(length + data)


def recv_msg(sock) -> bytes:
    """מקבל הודעה עם 4-byte length prefix"""
    # קרא 4 bytes של גודל
    raw_len = _recv_exact(sock, 4)
    if not raw_len:
        return b""
    msg_len = struct.unpack(">I", raw_len)[0]
    # קרא את כל ההודעה
    return _recv_exact(sock, msg_len)


def _recv_exact(sock, n: int) -> bytes:
    """קורא בדיוק n bytes מהסוקט"""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("החיבור נסגר בזמן קריאה")
        buf += chunk
    return buf


# ─────────────────────────────────────────────
#  RSA chunked (להצפנת נתונים גדולים ב-RSA בלבד)
#  RSA-2048 + OAEP-SHA256 מצפין מקסימום 190 בייט בכל פעם.
#  לכן מפרקים נתונים גדולים (כמו תמונות) לבלוקים.
#  זה ממחיש בדיוק למה RSA-בלבד איטי ולא פרקטי לקבצים גדולים!
# ─────────────────────────────────────────────

# גודל בלוק מקסימלי ל-RSA-2048 עם OAEP-SHA256:
#   key_size/8 - 2*hash_size - 2 = 256 - 64 - 2 = 190 bytes
RSA_CHUNK_PLAIN = 190
RSA_CHUNK_CIPHER = 256  # גודל בלוק מוצפן (key_size/8)


def rsa_encrypt_large(public_key, data: bytes) -> bytes:
    """מצפין נתונים גדולים ב-RSA ע״י פירוק לבלוקים (chunking)"""
    chunks = []
    for i in range(0, len(data), RSA_CHUNK_PLAIN):
        block = data[i:i + RSA_CHUNK_PLAIN]
        chunks.append(rsa_encrypt(public_key, block))
    return b"".join(chunks)


def rsa_decrypt_large(private_key, ciphertext: bytes) -> bytes:
    """מפענח נתונים גדולים ש-הוצפנו ב-rsa_encrypt_large"""
    plain = b""
    for i in range(0, len(ciphertext), RSA_CHUNK_CIPHER):
        block = ciphertext[i:i + RSA_CHUNK_CIPHER]
        plain += rsa_decrypt(private_key, block)
    return plain


def derive_key_from_password(username: str, password: str, size_bytes: int) -> bytes:
    """
    גוזר מפתח AES סימטרי משם משתמש+סיסמה (למצב AES-בלבד).
    משתמש ב-SHA-256 כ-KDF פשוט. בפרודקשן יש להשתמש ב-PBKDF2/scrypt.
    """
    digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
    digest.update((username + ":" + password).encode())
    full = digest.finalize()
    return full[:size_bytes]
