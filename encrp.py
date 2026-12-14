#!/usr/bin/env python3
"""
EncryptIt CLI — a length-preserving additive stream cipher

A Python implementation of a two-stage key-derivation additive (mod-256)
stream cipher. Both stages below were verified byte-exactly against the
bundled SAMPLE1.TXT / TEST.TXT pair, which was encrypted with the password
"<PASSWORD>".

The cipher
----------
A length-preserving additive (mod-256) stream cipher with a two-stage key
derivation.

Stage 1 — password -> working key   (Module1.bas `sub0100`, calling `sub00A9`)

    gv000C = the 64-byte hardcoded constant below. Note the literal
             backslash 0x5C before "TZ".

    if len(password) < 64:
        padded = password repeated (64 // len + 1) times   # >= 64 bytes,
        #                                              NOT truncated to 64
    else:
        padded = password                    # used as-is, even if > 64 bytes

    working_key[j] = (padded[j] + ((gv000C[j mod 64] mod 113) + 1)) mod 256
                     for j in 0 .. len(padded)-1

    => len(working_key) == len(padded), which depends on the password length.
       ("<PASSWORD>" is 6 chars -> 6*11 = 66-byte working key; "Abraham Lincoln"
       is 15 chars -> 75 bytes.) This is why the TEST.TXT keystream has period
       66 while an "Abraham Lincoln" keystream would have period 75.

Stage 2 — the cipher   (`sub00A9` encrypt / `sub009A` decrypt, 8-bit mode)

    K[i] = (working_key[i mod L] mod 113) + 1        where L = len(working_key)
    encrypt:  C[i] = (P[i] + K[i]) mod 256
    decrypt:  P[i] = (C[i] - K[i]) mod 256

Because K depends only on working_key mod 113, two passwords that are
congruent modulo 113 character-by-character encrypt identically — the cipher
literally Cannot tell them apart. "<PASSWORD>" and b"f\x01an\x03\t" are the same
key to this cipher.

There is also a 7-bit "ASCII En/Decryption" mode (gv0026 = -1, Module1.bas
`sub00B8`/`sub00C8`) that operates mod 127/126; this CLI implements the
default 8-bit binary mode, which is also what "File, Encrypt File" always uses.

Usage:
  encrp encrypt -k PASSWORD < plaintext > ciphertext.crp
  encrp decrypt -k PASSWORD < ciphertext.crp > plaintext
  encrp encrypt -i plaintext.txt -o ciphertext.crp -k PASSWORD
  encrp encrypt -k secret_key.txt < plaintext > ciphertext.crp   (-k takes a key file)
  encrp encrypt -p < plaintext > ciphertext.crp      (prompt for password)
  encrp decrypt -p < ciphertext.crp > plaintext      (prompt for password)

Input/output selection (highest precedence first):
  -i FILE / ENC_IN_FILE     input file (either may name it; CLI flag and env
                            are checked together, the last one wins)
  -o FILE / ENC_OUT_FILE    output file (same precedence rule as -i)
  no input source           stdin
  no output target          stdout

Key selection (highest precedence first):
  ENC_KEY_TEXT              literal password/key text
  -k KEY or ENC_KEY_FILE    if KEY names an existing file, that file's content
                            is the password; otherwise KEY itself is the
                            password. ENC_KEY_FILE (or --key-file) always
                            names a file. The CLI flag and env var are
                            checked together (the last one wins).
  -p                        prompt on the CLI for the password
"""

import argparse
import getpass
import os
import sys

# gv000C: the 64-byte hardcoded key-mixing constant.
GV000C = b">Ao =1<3B6aL<GLLb46(M<w5KN8kCq!+AlbU*/;I*\\TZ_]O*W9x/Jsa7L5kxG:4@"


def derive_working_key(password: bytes) -> bytes:
    """Stage 1 (sub0100): pad the password to >= 64 bytes, then encrypt it with
    gv000C. The result is the 'working key'; its length equals the padded
    password length (so it depends on the password length)."""
    if len(password) < 64:
        padded = password * (64 // len(password) + 1)
    else:
        padded = password
    return bytes(
        (padded[j] + ((GV000C[j % 64] % 113) + 1)) & 0xFF
        for j in range(len(padded))
    )


def _keystream_byte(working_key: bytes, i: int) -> int:
    """K[i] = (working_key[i mod L] mod 113) + 1."""
    return (working_key[i % len(working_key)] % 113) + 1


def encrypt(data: bytes, working_key: bytes) -> bytes:
    """C[i] = (P[i] + K[i]) mod 256.  `working_key` is any-length (see
    derive_working_key); it does NOT have to be 66 bytes."""
    return bytes((data[i] + _keystream_byte(working_key, i)) & 0xFF
                 for i in range(len(data)))


def decrypt(data: bytes, working_key: bytes) -> bytes:
    """P[i] = (C[i] - K[i]) mod 256."""
    return bytes((data[i] - _keystream_byte(working_key, i)) & 0xFF
                 for i in range(len(data)))


def validate_password(password: str):
    """Password rules enforced by the original UI (dir1.bas / MainForm.bas).
    Returns (is_valid, error_message)."""
    if len(password) < 6:
        return False, "The password must be at least 6 characters."
    for i in range(len(password) - 2):
        if password[i] == password[i + 1] == password[i + 2]:
            return False, "The password can't have three characters in a row alike."
    return True, ""


def _password_to_bytes(password: str) -> bytes:
    # The original is a 16-bit Windows 3.x (ANSI) app; latin-1 maps each
    # character 1:1 to a byte across the ASCII/Latin-1 range it supports.
    try:
        return password.encode("latin-1")
    except UnicodeEncodeError:
        return bytes(ord(c) & 0xFF for c in password)


def main():
    parser = argparse.ArgumentParser(
        description='EncryptIt CLI - a length-preserving additive stream cipher',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  echo "secret" | encrp encrypt -k "my password" > secret.crp
  encrp decrypt -k "my password" < secret.crp

  encrp encrypt -p < secret.txt > secret.crp     (prompt for password)

Passwords must be at least 6 characters and must not contain three identical
characters in a row. The output uses the 8-bit binary mode.
        '''
    )

    parser.add_argument('mode', choices=['encrypt', 'decrypt'],
                        help='Operation mode: encrypt or decrypt')
    parser.add_argument('-i', '--input',
                        help='Input file (default: stdin; overridable by ENC_IN_FILE)')
    parser.add_argument('-o', '--output',
                        help='Output file (default: stdout; overridable by ENC_OUT_FILE)')
    parser.add_argument('-p', '--prompt', action='store_true',
                        help='Prompt for password on the CLI')
    parser.add_argument('--key-hex',
                        help='Use a hex-encoded working key directly (bypasses the KDF)')

    # -k/--key doubles as the ENC_KEY_FILE env override: if its value names an
    # existing file, that file's content is the password; otherwise it is the
    # password itself. --key-file always means "read the password from here".
    parser.add_argument('-k', '--key',
                        help='Password (min 6 characters, no three identical '
                             'in a row), or a path to a file containing it. '
                             'Env fallback: ENC_KEY_FILE (file), ENC_KEY_TEXT '
                             '(literal text, wins over everything).')
    parser.add_argument('--key-file',
                        help='Read the password from this file (overridable '
                             'by ENC_KEY_FILE)')

    args = parser.parse_args()

    # Input/output resolution: the CLI flags are pre-seeded from their env
    # vars, so re-applying them lets the later flag win; ENC_* overrides only
    # when no CLI flag was given. A set-but-empty value counts as unset.
    in_file = args.input or os.environ.get('ENC_IN_FILE') or None
    out_file = args.output or os.environ.get('ENC_OUT_FILE') or None

    # Key resolution, highest precedence first:
    #   ENC_KEY_TEXT > -k/--key-file (CLI flag) > ENC_KEY_FILE (env) > -p prompt
    key_text = os.environ.get('ENC_KEY_TEXT') or None
    key_arg = args.key or args.key_file or os.environ.get('ENC_KEY_FILE') or None

    if args.key_hex:
        try:
            working_key = bytes.fromhex(args.key_hex)
        except ValueError:
            sys.exit("Error: --key-hex must be valid hex")
        if not working_key:
            sys.exit("Error: --key-hex must not be empty")
    elif key_text:
        is_valid, error = validate_password(key_text)
        if not is_valid:
            sys.exit(f"Error: {error}")
        working_key = derive_working_key(_password_to_bytes(key_text))
    elif key_arg:
        if os.path.isfile(key_arg):
            try:
                with open(key_arg, 'rb') as f:
                    password = f.read().decode('latin-1').rstrip('\r\n')
            except Exception as e:
                sys.exit(f"Error reading key file {key_arg}: {e}")
        else:
            password = key_arg
        is_valid, error = validate_password(password)
        if not is_valid:
            sys.exit(f"Error: {error}")
        working_key = derive_working_key(_password_to_bytes(password))
    elif args.prompt:
        password = getpass.getpass("Please enter the password: ")
        is_valid, error = validate_password(password)
        if not is_valid:
            sys.exit(f"Error: {error}")
        working_key = derive_working_key(_password_to_bytes(password))
    else:
        sys.exit("Error: Must provide a password via -k/--key (or its file), "
                 "--key-hex, ENC_KEY_TEXT/ENC_KEY_FILE, or -p")

    if in_file:
        try:
            with open(in_file, 'rb') as f:
                data = f.read()
        except Exception as e:
            sys.exit(f"Error reading input file {in_file}: {e}")
    else:
        try:
            data = sys.stdin.buffer.read()
        except Exception as e:
            sys.exit("Error reading from stdin: %s" % e)
    if len(data) == 0:
        sys.exit("Error: No input data")

    try:
        result = encrypt(data, working_key) if args.mode == 'encrypt' \
            else decrypt(data, working_key)
    except Exception as e:
        sys.exit(f"Error during {args.mode}: {e}")

    if out_file:
        try:
            with open(out_file, 'wb') as f:
                f.write(result)
        except Exception as e:
            sys.exit(f"Error writing output file {out_file}: {e}")
    else:
        try:
            sys.stdout.buffer.write(result)
            sys.stdout.buffer.flush()
        except Exception as e:
            sys.exit(f"Error writing to stdout: {e}")


if __name__ == '__main__':
    main()