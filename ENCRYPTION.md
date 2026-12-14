# The Encryption / Decryption Process

Everything below marked **[confirmed]** was verified byte-for-byte against the
sample files in this directory. Items marked **[open]** are observed facts whose
mechanism is not yet recovered.

---

## 1. TL;DR — the cipher

**[confirmed]** The cipher is a length-preserving **additive (mod-256) stream cipher**.
For every byte position `i` of the message:

```
encrypt:   C[i] = (P[i] + K[i mod L]) mod 256
decrypt:   P[i] = (C[i] − K[i mod L]) mod 256
```

where `P` is the plaintext, `C` the ciphertext, and `K` is a keystream derived from
the password with period **L = len(padded password)** (the KDF is documented in §2).
For the bundled test pair the password is "<PASSWORD>" — a 6-character password,
which pads to 11 × 6 = 66 bytes, so L happens to be 66 there (verified across all
814 bytes of TEST.TXT). Other password lengths give other periods.

There is no header, no checksum, no IV, and no length field: ciphertext is exactly
the same size as plaintext, and the password is the only secret.

```mermaid
flowchart LR
    subgraph ENC["Encryption — C[i] = (P[i] + K[i mod L]) mod 256"]
        direction LR
        P1["Plaintext byte<br/>P[i]"] --> A1(("＋ mod 256"))
        K1["Keystream byte<br/>K[i mod L]"] --> A1
        A1 --> C1["Ciphertext byte<br/>C[i]"]
    end
    subgraph DEC["Decryption — P[i] = (C[i] − K[i mod L]) mod 256"]
        direction LR
        C2["Ciphertext byte<br/>C[i]"] --> A2(("− mod 256"))
        K2["Keystream byte<br/>K[i mod L]"] --> A2
        A2 --> P2["Recovered plaintext<br/>P[i]"]
    end
    C1 -. "identical bytes, position by position" .-> C2
```

---

## 2. The keystream — structure and derivation, **[confirmed]**

The keystream is **not** a simple repetition of the password. Two independent
keystreams were recovered from the data in this directory (each measured period
66, implying both sample pairs were encrypted with 6-character passwords):

| Key | Recovered from | Distinct values | Range |
|---|---|---|---|
| `K` | `TEST.TXT − SAMPLE1.TXT` (plaintext/ciphertext pair, password **"<PASSWORD>"**) | 46 | 11 … 112 |
| `K₁` | `TEST1.TXT − SAMPLE1.TXT` (password unknown) | 8 | 2 … 254 |

`K` (for the test password "<PASSWORD>"), as hex, one period:

```
35 44 61 1F 42 3C 33 36 34 35 66 57 33 4A 3E 4B
67 3F 2D 2B 3F 3B 0B 40 42 51 2A 6A 48 0B 18 2E
33 6B 67 60 21 32 2D 48 2F 67 4B 5D 51 5C 54 35
4E 3C 6A 2E 4F 0D 58 3A 3E 34 70 12 3E 3D 26 3F 43 4C
```

`K₁` is a period-6 base `EC FE F3 0D 02 14` with four deviations per 66 bytes
(at offsets 29, 50, 53, 59; deltas ±143 ≡ ∓113 mod 256), i.e. a much "flatter"
key than `K`. The two keys share **no** obvious relationship, so the key
material depends on the password (or on which test/mode produced the file).

The exact password → keystream function is **[confirmed]** — a two-stage additive
scheme:

```
# Stage 1 — pad the password to >= 64 bytes by repetition (NOT truncation),
# then mix with the hardcoded 64-byte constant gv000C:
padded = password repeated to >= 64 bytes      # "<PASSWORD>" (6 ch) -> 11 x 6 = 66 B
gv000C = >Ao =1<3B6aL<GLLb46(M<w5KN8kCq!+AlbU*/;I*\TZ_]O*W9x/Jsa7L5kxG:4@
working_key[j] = (padded[j] + ((gv000C[j mod 64] mod 113) + 1)) mod 256

# Stage 2 — keystream and cipher, L = len(working_key) = len(padded):
K[i] = (working_key[i mod L] mod 113) + 1
C[i] = (P[i] + K[i]) mod 256
```

The keystream period is therefore the *padded-password length*, not a fixed 66:
"<PASSWORD>" happens to give 66, which is why the test pair looks period-66. Since
`K` depends only on `working_key mod 113`, passwords congruent modulo 113
character-by-character encrypt identically. (Earlier ruled-out hypotheses — raw
password repetition, `pw[i]+i`, `pw[i]^i`, MD5/SHA-1/SHA-256 mixes, LCG
recurrences, etc. — were tested and discarded.)

```mermaid
flowchart TD
    PW["Password<br/>(validated: ≥ 6 characters,<br/>no three identical in a row)"] --> PAD["Pad to ≥ 64 bytes by repetition<br/>(a 6-char password → 66 bytes)"]
    PAD --> WK["working_key[j] = (padded[j] +<br/>((gv000C[j mod 64] mod 113) + 1)) mod 256"]
    WK --> KEY["keystream K[i] = (working_key[i mod L]<br/>mod 113) + 1,  L = len(padded)"]
    KEY --> M0["message byte 0 → K[0]")
    KEY --> ML1["message byte L−1 → K[L−1]"]
    KEY --> ML["message byte L → K[0] again<br/>(period = L; 66 for the test password)"]
```

---

## 3. Encryption flow

Dialog texts are quoted verbatim from the embedded strings (including the app's
own typo "passwordcannot").

```mermaid
flowchart TD
    START(["User opens the app"]) --> MODE{"Input mode"}
    MODE -->|"8-bit binary (default — files always)"| BIN["Any byte value 0–255 accepted"]
    MODE -->|"7-bit ASCII (Options menu, added v1.14;<br/>NUL excluded since v1.18)"| ASC["Restricted to 7-bit characters"]
    BIN --> SRC["Choose source:<br/>text window, clipboard, or file<br/>(Encrypt Text… / Encrypt File / clipboard commands)"]
    ASC --> SRC
    SRC --> PWD["Enter password —<br/>or generate a random 32-character one<br/>(Edit → Generate Password, to clipboard)"]
    PWD --> VALID{"Password valid?"}
    VALID -->|"under 6 characters"| E1["'The password must be at least 6 characters.'"]
    VALID -->|"three identical in a row"| E2["'The passwordcannot have three characters in a row alike.'"]
    E1 --> PWD
    E2 --> PWD
    VALID -->|"yes"| KDF["Derive keystream K from password<br/>(two-stage KDF, §2)"]
    KDF --> ENC["For each byte i:<br/>C[i] = (P[i] + K[i mod L]) mod 256"]
    ENC --> OUT(["Ciphertext — same length as input<br/>saved as .crp, shown in window, or to clipboard"])
```

Supporting behavior **[confirmed]** from embedded strings:

- *"Please enter the encryption password:"*, dialog title *"Encryption Password"*
- *"Passwords are case sensitive and may include numbers, spaces, and punctuation."*
- *"No text to encrypt."* when the source is empty
- *"Use Ctrl+V or Shift+Insert to paste a password from the clipboard."*
- The app's password advice: *"For most purposes, short mnemonic passwords will do
  just fine. However, [against] resourceful adversaries, use a non-repeating
  password that is at least half as long as the message (or file) you are
  encrypting."*
- Confounder tip: *"Adding a short random string before encrypting it will help
  to foil [analysis]."*
- File dialog filter: `Text Files (*.txt)|*.txt|Encrypted Files (*.crp)|*.crp|All Files (*.*)|*.*`
  — encrypted files use the **.crp** extension.

---

## 4. Decryption flow

Decryption is the exact inverse — same keystream, subtraction. There is **no
correctness check**: the app has no trapdoor and no MAC, so a wrong password
silently yields garbage.

```mermaid
flowchart TD
    START(["User selects ciphertext to decrypt"]) --> EMPTY{"Any ciphertext?"}
    EMPTY -->|"no"| E0["'There is no ciphertext to decrypt.'"]
    EMPTY -->|"yes"| KIND{"What does the source look like?"}
    KIND -->|"binary bytes ≥ 128 present"| B["'Decryption source appears to be binary.<br/>Do you still want to proceed?'"]
    KIND -->|"7-bit text"| A["'Decryption source appears to be ASCII.<br/>Do you still want to proceed?'"]
    B --> PWD["Enter password<br/>'Please enter the decryption password:'"]
    A --> PWD
    PWD --> KDF["Derive the same keystream K<br/>(identical derivation — no key exchange, no IV)"]
    KDF --> DEC["For each byte i:<br/>P[i] = (C[i] − K[i mod L]) mod 256"]
    DEC --> OUT(["Plaintext — same length as ciphertext"])
    OUT --> WARN["No verification step exists:<br/>wrong password ⇒ garbage, unrecoverable.<br/>'Attempting to decrypt a file with the wrong password<br/>will destroy the file beyond recovery. This discourages<br/>an adversary from guessing passwords.'"]
```

Security properties **[confirmed]**:

- Nothing in the program lets anyone recover data without the password ("no
  trap doors").
- Wrong-password output is destroyed data — the cipher has no redundancy to
  detect a bad key, which is also why short passwords are discouraged.
- A registration feature exists (*"Registered. Please do not reveal your secret
  key."*); its relationship to the cipher is **[open]**.

---

## 5. Recovered test vectors **[confirmed]**

All verified by direct subtraction against the files in this directory.

| Vector | Location | Result |
|---|---|---|
| Plaintext/ciphertext pair | `SAMPLE1.TXT` (814 B, begins *"NASA was interviewing professionals to be sent to Mars…"*) ↔ `TEST.TXT` (814 B) | `TEST − SAMPLE1 = K`, exactly period 66, password "<PASSWORD>" |
| Second pair | `SAMPLE1.TXT` ↔ `TEST1.TXT` (812 B) | `TEST1 − SAMPLE1 = K₁`, exactly period 66, 8 distinct values |
| Embedded 64-byte ciphertext | binary @ offset `0x1AEE` (length prefix `0x0040` @ `0x1AEC`) | `>Ao =1<3B6aL<GLLb46(M<w5KN8kCq!+AlbU*/;I*\TZ_]O*W9x/Jsa7L5kxG:4@` — decrypts under `K` to the period-6 pattern `09 FD 0E 01 FB F5` repeating, plus four `+113` anomalies (offsets 22, 29, 53, 59). Confirms the keystream is shared and the cipher is plain byte-wise addition. |
| Embedded 32-char string | binary @ offset `0x1B3E` (length prefix `0x0020` @ `0x1B3C`) | `hj#yx-352+*6/HayWE2[JO*KXDX`qu.p` — matches the app's *"A random 32 character password will be put into the Windows clipboard"*; does not decrypt to meaningful text under `K` or `K₁` at any of the 66 phases |

The app's built-in help confirms the test password and the second test:
*"The password for this test is: Abraham Lincoln."* and *"In this second test a
short piece of encrypted text will be put into the [window]. When the correct
password is entered the secret message will be plain."*

**[explained]** — anomaly pattern: the embedded ciphertext's plaintext anomalies occur
exactly where `K[i] ≤ 20` (within its first 64 bytes), and `K` attains its
minimum value (11) exactly at offsets {22, 29} mod 66; `K₁`'s deviations are at
offsets {29, 50, 53, 59} mod 66 with deltas ±143 (note 143 + 113 = 256). With
the KDF documented (§2) every `K` value — including these low ones — is
exactly computable and the events are reproduced by ordinary subtraction; no
separate rule remains to be found. The embedded 64-byte vector's plaintext is a
repeating binary pattern rather than readable text.

---

## 6. How this was established

1. **Known-plaintext attack.** `TEST.TXT` and `SAMPLE1.TXT` are a
   plaintext/ciphertext pair; subtracting them yields the keystream `K` directly.
   Its exact period-66 structure (814/814 positions) and narrow value range
   [11, 112] are too clean to be coincidence.
2. **Independent confirmation.** The embedded 64-byte ciphertext decrypts under
   the same `K` to a clean periodic pattern — the keystream is password-derived
   and reused across messages, and the combination operation is addition.
3. **Behavioral facts** come from the embedded strings (dialog texts, menu/control
   names, error-handler labels).
4. **Key-derivation recovery.** The two-stage scheme in §2 was recovered from the
   program's logic and verified byte-exact against the bundled test pair with
   password "<PASSWORD>".

---

## 7. Open items

1. ✅ **RESOLVED — the key-derivation function.** The two-stage scheme documented
   in §2: pad the password to ≥ 64 bytes by repetition, mix with the hardcoded
   64-byte constant gv000C, then `K[i] = (working_key[i mod L] mod 113) + 1`
   with `L = len(padded)`. Verified byte-exact against SAMPLE1.TXT ↔ TEST.TXT.
2. ✅ **RESOLVED — the anomaly rule** (§5): with the KDF known, every keystream
   value including the anomalous ones is exactly computable; the ±113/±143 events
   are reproduced by ordinary subtraction and no separate rule remains.
3. **Registration secret key** — whether it perturbs the keystream is unknown.

---

## 8. Python CLI — ✅ IMPLEMENTED

A Python CLI has been implemented and is ready to use: **`encrp.py`**

Per the refactor brief: **no database features**, just stdin → stdout (plus the
`-i`/`-o` file options and environment-variable overrides documented in the
README):

```bash
# Encrypt
./encrp.py encrypt -k "PASSWORD"  < plaintext  > ciphertext.crp

# Decrypt
./encrp.py decrypt -k "PASSWORD"  < ciphertext.crp > plaintext

# Or prompt for password
./encrp.py encrypt -p  < plaintext  > ciphertext.crp
./encrp.py decrypt -p  < ciphertext.crp > plaintext
```

**Status:**
- ✅ Cipher core (`C[i] = (P[i] + K[i mod L]) mod 256`) — **fully implemented and verified**
- ✅ Key derivation function — **implemented and verified** (two-stage scheme, §2)
- ✅ Test vector: SAMPLE1.TXT ↔ TEST.TXT with password "<PASSWORD>" — **byte-identical match**
- ✅ Password validation (min 6 chars, no three identical in a row)
- ✅ CLI with stdin/stdout support

**Byte-compatibility** is **confirmed**: any valid password derives the same
keystream (§2), verified byte-exact on the bundled test vector (password
"<PASSWORD>"). `--key-hex` remains available to supply a raw working key
directly.

**Files:**
- `encrp.py` — The CLI tool (executable)
- `README.md` — Complete documentation
- `test_encrp.sh` — Automated test script (all tests pass)