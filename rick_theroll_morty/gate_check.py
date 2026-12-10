"""
rick_theroll_morty - THE GATE candidate checker

Reproduces sub_140003C40 offline:
  phrase -> normalize -> SHA-256 (sub_140001BF0) -> AES-256 key
  -> AES-256-ECB decrypt 48 bytes (unk_1400061A0)
  -> check PKCS#7 padding -> SHA-256(plaintext) == unk_140006180

Fill in the two hex strings from the binary (IDA: select bytes, Shift+E -> hex),
then run:
  python gate_check.py "candidate one" "candidate two"
  python gate_check.py -f candidates.txt
"""
import hashlib
import sys

# 48 bytes at unk_1400061A0 (encrypted flag)
CIPHERTEXT_HEX = (
    "21 1E 95 BD 6C FC C3 2D DB 1D C2 5A 0D 4F A1 F7 "  # 0x1400061A0 (block 1)
    "BB 63 10 4A 8D E2 C9 3A E7 EE 8E 85 D4 33 F5 0A "  # 0x1400061B0 (block 2)
    "9F 0F AB D2 41 54 8E 3C 58 A2 EB A8 7F C6 61 12"   # 0x1400061C0 (block 3)
)
# 32 bytes at unk_140006180 (SHA-256 of the decrypted flag)
FLAG_HASH_HEX = (
    "30 08 0F 90 88 EB 62 17 9E A8 14 0F 69 F8 03 6E "
    "AF F6 EE 72 BF AD 48 72 F4 82 46 48 18 CA 47 5D"
)


def aes256_ecb_decrypt(key: bytes, data: bytes) -> bytes:
    try:
        from Crypto.Cipher import AES  # pycryptodome
        return AES.new(key, AES.MODE_ECB).decrypt(data)
    except ImportError:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        d = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
        return d.update(data) + d.finalize()


def normalize(line: str) -> bytes:
    """Same as the binary: skip leading spaces/tabs, stop at CR/LF,
    lowercase every char, trim trailing spaces/tabs. Inner spaces are kept."""
    s = line.lstrip(" \t")
    for stop in ("\r", "\n"):
        s = s.split(stop, 1)[0]
    s = s.lower().rstrip(" \t")
    return s.encode("latin-1", errors="replace")[:512]


def check(phrase: str, ct: bytes, flag_hash: bytes):
    key = hashlib.sha256(normalize(phrase)).digest()
    pt = aes256_ecb_decrypt(key, ct)
    pad = pt[47]
    if not 1 <= pad <= 16:
        return None
    msg = pt[: 48 - pad]
    if flag_hash is not None:
        return msg if hashlib.sha256(msg).digest() == flag_hash else None
    # No hash yet: weaker check = strict PKCS#7 + printable ASCII plaintext
    if pt[48 - pad:] == bytes([pad]) * pad and all(32 <= b < 127 for b in msg):
        return msg
    return None


def main():
    if "PUT_" in CIPHERTEXT_HEX:
        sys.exit("Fill in the remaining ciphertext bytes first.")
    ct = bytes.fromhex(CIPHERTEXT_HEX.replace(" ", ""))
    assert len(ct) == 48, "check the dumped ciphertext length"
    if "PUT_" in FLAG_HASH_HEX:
        fh = None
        print("[!] FLAG_HASH_HEX not set: using padding + printable check only")
    else:
        fh = bytes.fromhex(FLAG_HASH_HEX.replace(" ", ""))
        assert len(fh) == 32, "check the dumped hash length"

    args = sys.argv[1:]
    if args[:1] == ["-f"]:
        with open(args[1], encoding="utf-8") as f:
            candidates = [l for l in f if l.strip()]
    else:
        candidates = args

    for c in candidates:
        flag = check(c, ct, fh)
        if flag is not None:
            print(f"[+] phrase: {normalize(c).decode()!r}")
            print(f"[+] FLAG  : {flag.decode(errors='replace')}")
            return
    print(f"[-] none of {len(candidates)} candidate(s) matched")


if __name__ == "__main__":
    main()
