# EncryptIt CLI

A standalone Python CLI implementing a length-preserving additive (mod-256) stream cipher with a two-stage key derivation. The implementation has been verified byte-exactly against bundled fixture pairs for any valid password.

## What is This?

This is a self-contained encryption tool: no dependencies beyond Python 3.6+, no headers, no padding. Ciphertext is exactly the same size as plaintext, so files stay interchangeable with their originals in size — useful for formats that care about length.

## The Cipher

EncryptIt uses a **length-preserving additive (mod-256) stream cipher** with a two-stage key derivation.

### Stage 1 — password → working key

```
padded = password repeated until >= 64 bytes   # NOT truncated to 64!
gv000C = ">Ao =1<3B6aL<GLLb46(M<w5KN8kCq!+AlbU*/;I*\TZ_]O*W9x/Jsa7L5kxG:4@"
         # 64-byte hardcoded key-mixing constant

working_key[j] = (padded[j] + ((gv000C[j mod 64] mod 113) + 1)) mod 256
```

### Stage 2 — the cipher (L = len(working_key), i.e. the padded-password length)

```
K[i]      = (working_key[i mod L] mod 113) + 1
encrypt:  C[i] = (P[i] + K[i]) mod 256
decrypt:  P[i] = (C[i] - K[i]) mod 256
```

### Key Properties

- **Length-preserving**: ciphertext is exactly the same size as plaintext
- **No header**: no IV, checksum, or length field
- **No verification**: wrong password silently produces garbage
- **Keystream period is L** — the padded-password length, *not* a fixed number. A 6-character password pads to 11 × 6 = 66 bytes, giving a period-66 keystream; a 15-character password would give period 75.
- Since `K` depends only on `working_key mod 113`, two passwords that are congruent modulo 113 character-by-character encrypt identically.

## Password Rules

- Password must be at least **6 characters**
- Password **cannot have three identical characters in a row**
- Passwords are **case sensitive**
- May include numbers, spaces, and punctuation

## Installation

The script is standalone and requires only Python 3.6+:

```bash
chmod +x encrp.py
```

## Usage

### Encrypt a file

```bash
cat secret.txt | ./encrp.py encrypt -k "MyPassword" > secret.crp
```

### Decrypt a file

```bash
cat secret.crp | ./encrp.py decrypt -k "MyPassword" > secret.txt
```

### Using stdin/stdout redirection

```bash
# Encrypt
./encrp.py encrypt -k "MyPassword" < plaintext.txt > encrypted.crp

# Decrypt
./encrp.py decrypt -k "MyPassword" < encrypted.crp > decrypted.txt
```

### Input/output files (`-i` / `-o`)

```bash
# Encrypt without touching stdin/stdout
./encrp.py encrypt -i plaintext.txt -o encrypted.crp -k "MyPassword"

# Decrypt to a file
./encrp.py decrypt -i encrypted.crp -o plaintext.txt -k "MyPassword"
```

`-i` is mutually exclusive with stdin redirection (if both are given, the file
wins) and `-o` likewise with stdout redirection. With neither flag, input comes
from stdin and output goes to stdout.

### Password as a file or a literal string (`-k`)

`-k` takes either form: if its value names an **existing file**, that file's
content (minus one trailing newline) is the password; otherwise the value
itself is the password. Use `--key-file PATH` to force file semantics.

```bash
./encrp.py encrypt -i plaintext.txt -o encrypted.crp -k secret_key.txt
./encrp.py encrypt -i plaintext.txt -o encrypted.crp -k "MyPassword"   # literal
```

### Environment variables

Every flag above can also be supplied via the environment. Precedence,
**highest first**:

| Variable / flag | Meaning |
|---|---|
| `ENC_KEY_TEXT` | Literal password text — wins over everything else key-related |
| `-k` / `--key-file` | Key from CLI flag (file-or-literal for `-k`) |
| `ENC_KEY_FILE` | Path to a file containing the password (used when no `-k`/`--key-file` given) |
| `-p` | Prompt on the CLI |
| `ENC_IN_FILE` | Input file — used when no `-i` flag is given |
| `ENC_OUT_FILE` | Output file — used when no `-o` flag is given |
| (nothing) | stdin in, stdout out |

```bash
# Everything from env, no flags at all:
ENC_IN_FILE=secret.txt ENC_OUT_FILE=secret.crp ENC_KEY_FILE=key.txt \
    ./encrp.py encrypt

# ENC_KEY_TEXT wins even over a bogus ENC_KEY_FILE:
ENC_KEY_TEXT="MyPassword" ENC_IN_FILE=secret.txt ENC_OUT_FILE=secret.crp \
    ./encrp.py encrypt
```

### Prompt for password

```bash
./encrp.py encrypt -p < secret.txt > secret.crp
./encrp.py decrypt -p < secret.crp > secret.txt
```

### Use a hex-encoded working key directly

```bash
# Bypasses the KDF; accepts a working key of any length
./encrp.py encrypt --key-hex <hex-working-key> < input > output
```

## Encrypt Test Corpus (`encrypt_test/`)

The `encrypt_test/` directory holds an end-to-end fixture used by the tests:

- `pass.txt` — the password the fixture files were encrypted with (one line)
- `original/` — plaintext files (`SAMPLE1.TXT` … `SAMPLE5.TXT`)
- `encrypted/` — the same files, encrypted with the password in `pass.txt`

For every pair: encrypting `original/<name>` with the `pass.txt` key produces a
byte-identical match with `encrypted/<name>`, and decrypting `encrypted/<name>`
with that key reproduces `original/<name>` exactly. Run it locally with
`./test_encrypt_fixture.sh`.

## Tests

- `./test_encrp.sh` — cipher verification against the bundled SAMPLE1.TXT / TEST.TXT pair (see its header for the password used), plus round-trip, wrong-password, and password-validation checks.
- `./test_encrypt_fixture.sh` — encrypt/decrypt round-trip over every file pair in `encrypt_test/`.
- `./test_cli_options.sh` — covers the `-i`/`-o`, key-file-vs-literal `-k`, `--key-file`, and environment-variable behaviors above, using the same fixture.

A GitHub Actions workflow (`.github/workflows/test.yml`) runs the fixture and CLI-option tests on every push/PR to `main` and via manual dispatch.

## Why Python?

- Works on any platform (Linux, macOS, Windows)
- No need for a legacy runtime
- Easy to script and automate
- Can process stdin/stdout streams
- Single self-contained file