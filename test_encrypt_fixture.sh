#!/bin/bash
# Round-trip test for the encrypt_test/ fixture.
#
# For every file in encrypt_test/original/, this script:
#   1. Encrypts it with the password from encrypt_test/pass.txt and checks
#      the result is byte-identical to encrypt_test/<same name>.
#   2. Decrypts that encrypted file with the same password and checks the
#      result is byte-identical to the original.
#
# The password must satisfy encrp.py's rules (>= 6 characters, no three
# identical in a row); the fixture password does.

cd "$(dirname "$0")" || exit 1

FIXTURE="encrypt_test"
PASS_FILE="$FIXTURE/pass.txt"
ORIG_DIR="$FIXTURE/original"
ENC_DIR="$FIXTURE/encrypted"

if [ ! -f "$PASS_FILE" ]; then
    echo "Error: $PASS_FILE not found"
    exit 1
fi

# Read the password (first line, trailing whitespace stripped).
password="$(head -n 1 "$PASS_FILE" | tr -d '\r\n')"
if [ -z "$password" ]; then
    echo "Error: $PASS_FILE is empty"
    exit 1
fi

pass=0; fail=0
ok()  { echo "  PASS: $1"; pass=$((pass+1)); }
bad() { echo "  FAIL: $1"; fail=$((fail+1)); }

echo "=== encrypt_test fixture round-trip ==="
echo "Password source: $PASS_FILE"
echo

shopt -s nullglob
files=("$ORIG_DIR"/*)
if [ ${#files[@]} -eq 0 ]; then
    echo "Error: no files found in $ORIG_DIR/"
    exit 1
fi

tmp_enc="$(mktemp)"
tmp_dec="$(mktemp)"
trap 'rm -f "$tmp_enc" "$tmp_dec"' EXIT

for orig in "${files[@]}"; do
    name="$(basename "$orig")"
    enc="$ENC_DIR/$name"

    if [ ! -f "$enc" ]; then
        bad "$name: no matching file in $ENC_DIR/"
        continue
    fi

    # Encrypt the original and compare with the committed ciphertext.
    if python3 encrp.py encrypt -k "$password" < "$orig" > "$tmp_enc" 2>/dev/null && \
       cmp -s "$tmp_enc" "$enc"; then
        ok "$name: encrypt matches $ENC_DIR/$name"
    else
        bad "$name: encrypt output differs from $ENC_DIR/$name"
    fi

    # Decrypt the committed ciphertext and compare with the original.
    if python3 encrp.py decrypt -k "$password" < "$enc" > "$tmp_dec" 2>/dev/null && \
       cmp -s "$tmp_dec" "$orig"; then
        ok "$name: decrypt matches $ORIG_DIR/$name"
    else
        bad "$name: decrypt output differs from $ORIG_DIR/$name"
    fi
done

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]