# rick_theroll_morty — Writeup

> The phrase and the flag are redacted because this is a live flag challenge on crackmes.one. Solve it yourself!

| | |
|---|---|
| **Crackme** | rick_theroll_morty by Waze_r |
| **Platform** | Windows, x86-64, C/C++ (MinGW) |
| **Difficulty** | 2.0 |
| **Tools** | IDA, Python 3 (pycryptodome) |

## TL;DR

The passphrase is hashed with SHA-256, and the hash is used as an AES-256 key to decrypt a 48-byte encrypted flag stored in `.rdata`. The decrypted plaintext is checked against a stored SHA-256 hash. Because the flag only exists in encrypted form, patching the comparison is useless: the correct phrase is required. The phrase comes from the hints, and I verified it offline with a small Python script before running the binary.

- **Phrase:** `[redacted]`
- **Flag:** `CMO{[redacted]}`

---

## 1. First look

Running the program shows a single prompt:

```
  ####  THE GATE  ####
  speak the phrase and the gate opens.
  (hint: it's a big meme. a clue was left for you elsewhere.)

  >
```

A wrong answer prints `[x] ACCESS DENIED.` followed by `the gate does not move. you are... let down.`

Searching for the `THE GATE` string in IDA leads straight to the function that handles everything: `sub_140003C40`, which is `main`.

## 2. Analysis of `main` (`sub_140003C40`)

### 2.1 Reading and normalizing input

```c
if ( fgets(Buffer, 512, stdin) )
{
    // skip leading spaces (0x20) and tabs (0x09)
    // copy until CR/LF/NUL, applying tolower() to every char
    // trim trailing spaces and tabs
}
```

So the input is **case-insensitive** and **leading/trailing whitespace is ignored**. Inner spaces are kept.

One detail that looks odd in the decompiler output:

```c
Buffer[v4 + 511] = v5;
```

This is not an overflow bug. On the stack, `Buffer` (512 bytes at `rbp-418h`) is directly followed by `v84` (at `rbp-218h`), so `Buffer[v4 + 511]` is really `v84[v4 - 1]`. The normalized input ends up in `v84`.

### 2.2 Key derivation

```c
sub_140001BF0(v84, len, &v73);   // 32-byte output into v73 + v74
```

`sub_140001BF0` produces 32 bytes and is used again later to hash the decrypted plaintext. It is **SHA-256** (confirmed at the end, when my Python reimplementation using `hashlib.sha256` matched the stored hash exactly).

### 2.3 AES-256 key expansion

The 32-byte hash is loaded into `xmm2`/`xmm1` and expanded with `aeskeygenassist`:

```
aeskeygenassist xmm4, xmm1, 1
aeskeygenassist xmm4, xmm0, 0
aeskeygenassist xmm4, xmm1, 2
...
aeskeygenassist xmm1, xmm1, 40h
```

Seven rcon values (`1, 2, 4, 8, 10h, 20h, 40h`), a 32-byte key and 15 round keys (`v77[0..12]`, `v78[0..1]`) — this is the standard **AES-256** key schedule.

### 2.4 Decryption

```c
do {
    block = load(&unk_1400061A0 + v9);
    // aesimc on round keys -> decryption key schedule
    // xor with last round key, aesdec x13, aesdeclast with round key 0
    store(&v75[v9], block);
    v9 += 16;
} while ( v9 != 48 );
```

Three 16-byte blocks are decrypted independently, with no chaining between blocks, so the mode is **AES-256-ECB**. The plaintext is written to `v75`.

### 2.5 Verification

```c
pad = v75[47];
if ( pad - 1 <= 0xF ) {               // PKCS#7 padding, 1..16
    len = 48 - pad;
    sub_140001BF0(v75, len, Buf1);    // SHA-256 of plaintext
    if ( !memcmp(Buf1, &unk_140006180, 0x20) ) {
        puts("\n  the gate swings open.");
        printf("  FLAG: %.*s\n\n", len, v75);
    }
}
```

The last byte is treated as **PKCS#7** padding. The unpadded plaintext is hashed and compared with the 32-byte value at `0x140006180`. On success, the **plaintext itself is the flag**.

### 2.6 Full flow

```
input -> trim + lowercase -> SHA-256 -> AES-256 key
      -> AES-256-ECB decrypt 48 bytes @ 0x1400061A0
      -> check PKCS#7 padding
      -> SHA-256(plaintext) == 32 bytes @ 0x140006180 ?
      -> print plaintext as FLAG
```

## 3. Why patching does not work

The flag is never stored in plaintext. It only appears after decryption with the key derived from the correct phrase. Patching the `memcmp` jump would just print 48 bytes of garbage decrypted with the wrong key. Brute-forcing a free-form English phrase is also not realistic. The only way in is to find the phrase.

## 4. Looking for the "clue elsewhere"

The hint says a clue was left elsewhere, so I checked whether anything runs before `main`.

| Function | Identified as | Result |
|---|---|---|
| `sub_140002017` | `__main` (runs global constructors once) | MinGW CRT |
| `sub_140001F9F` | `__do_global_ctors` (walks `__CTOR_LIST__` at `0x1400068F0`) | MinGW CRT |
| `sub_140001670` | `__gcc_register_frame` (registers EH frame info via `libgcc_s_dw2-1.dll`) | MinGW CRT |

Note: IDA shows `__CTOR_LIST__` as `dword_1400068F0`, but on x64 it is an array of 8-byte function pointers.

Nothing hidden there. The clue turned out to be outside the code:

- **The crackme description** says the answer is a phrase "everybody knows if u have done pranks before". The best-known internet prank is the Rickroll.
- **The challenge name** `rick_theroll_morty` contains "rick roll".
- **The failure message** "you are... let down." is a nod to the same song.

So the phrase should be related to the Rickroll meme.

## 5. Offline verification

To avoid guessing blindly in the binary, I dumped the two data blobs from `.rdata`:

```
0x140006180  (32 bytes, SHA-256 of flag)
30 08 0F 90 88 EB 62 17 9E A8 14 0F 69 F8 03 6E
AF F6 EE 72 BF AD 48 72 F4 82 46 48 18 CA 47 5D

0x1400061A0  (48 bytes, encrypted flag)
21 1E 95 BD 6C FC C3 2D DB 1D C2 5A 0D 4F A1 F7
BB 63 10 4A 8D E2 C9 3A E7 EE 8E 85 D4 33 F5 0A
9F 0F AB D2 41 54 8E 3C 58 A2 EB A8 7F C6 61 12
```

Then I reimplemented the check in Python:

```python
import hashlib
from Crypto.Cipher import AES

CT = bytes.fromhex(
    "211E95BD6CFCC32DDB1DC25A0D4FA1F7"
    "BB63104A8DE2C93AE7EE8E85D433F50A"
    "9F0FABD241548E3C58A2EBA87FC66112")
FLAG_HASH = bytes.fromhex(
    "30080F9088EB62179EA8140F69F8036E"
    "AFF6EE72BFAD4872F482464818CA475D")

def normalize(s):
    s = s.lstrip(" \t").split("\r")[0].split("\n")[0]
    return s.lower().rstrip(" \t").encode()

def check(phrase):
    key = hashlib.sha256(normalize(phrase)).digest()
    pt = AES.new(key, AES.MODE_ECB).decrypt(CT)
    pad = pt[-1]
    if not 1 <= pad <= 16:
        return None
    msg = pt[:48 - pad]
    return msg if hashlib.sha256(msg).digest() == FLAG_HASH else None

for c in open("candidates.txt"):
    if (flag := check(c)):
        print(repr(c.strip()), "->", flag.decode())
        break
```

The candidate list contained a few Rickroll-related phrases and spelling variants. One of them matched:

```
'[redacted]' -> CMO{[redacted]}
```

The SHA-256 of the decrypted plaintext matches the stored hash, which also confirms that `sub_140001BF0` is SHA-256.

## 6. Running the binary

Note: if you double-click the exe, the console window closes right after the result is printed. Run it from `cmd` instead:

```
> the_gate.exe
  ####  THE GATE  ####
  speak the phrase and the gate opens.
  (hint: it's a big meme. a clue was left for you elsewhere.)

  > [redacted]

  the gate swings open.
  FLAG: CMO{[redacted]}
```

![the gate swings open](the_gate_result.png)

## 7. Summary

- Input is normalized (trim + lowercase), hashed with SHA-256, and used as an AES-256 key.
- The flag is stored AES-256-ECB encrypted with PKCS#7 padding and verified by its SHA-256.
- Patching is pointless because the flag only exists encrypted. The key has to be the real phrase.
- The pre-`main` code is standard MinGW CRT, so the "clue elsewhere" is the description, the challenge name and the failure message, all pointing to the Rickroll.
- Verified offline with a Python reimplementation, then confirmed on the real binary.

**Phrase:** `[redacted]`

**Flag:** `CMO{[redacted]}`
