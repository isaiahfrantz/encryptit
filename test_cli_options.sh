#!/bin/bash
# CLI option tests for encrp.py: -i/-o file I/O, -k as key-file-or-literal,
# --key-file, and the ENC_IN_FILE / ENC_OUT_FILE / ENC_KEY_FILE / ENC_KEY_TEXT
# environment variables, including precedence.

cd "$(dirname "$0")" || exit 1

FIXTURE="encrypt_test"
PASS_FILE="$FIXTURE/pass.txt"

pass=0; fail=0
ok()  { echo "  PASS: $1"; pass=$((pass+1)); }
bad() { echo "  FAIL: $1"; fail=$((fail+1)); }

echo "=== encrp.py CLI option tests ==="
echo

[ -f "$PASS_FILE" ] || { echo "Error: $PASS_FILE not found"; exit 1; }

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# --- [1] -i / -o with a literal password -----------------------------------
if ./encrp.py encrypt -i "$FIXTURE/original/SAMPLE1.TXT" -o "$TMP/e1.crp" \
        -k "$(head -n1 "$PASS_FILE")" && \
   cmp -s "$TMP/e1.crp" "$FIXTURE/encrypted/SAMPLE1.TXT"; then
    ok "[1a] -i/-o encrypt with literal -k matches fixture ciphertext"
else
    bad "[1a] -i/-o encrypt with literal -k"
fi

if ./encrp.py decrypt -i "$FIXTURE/encrypted/SAMPLE1.TXT" -o "$TMP/d1.txt" \
        -k "$(head -n1 "$PASS_FILE")" && \
   cmp -s "$TMP/d1.txt" "$FIXTURE/original/SAMPLE1.TXT"; then
    ok "[1b] -i/-o decrypt with literal -k matches fixture original"
else
    bad "[1b] -i/-o decrypt with literal -k"
fi

# --- [2] -k pointing at a key FILE ------------------------------------------
if ./encrp.py encrypt -i "$FIXTURE/original/SAMPLE2.TXT" -o "$TMP/e2.crp" \
        -k "$PASS_FILE" && \
   cmp -s "$TMP/e2.crp" "$FIXTURE/encrypted/SAMPLE2.TXT"; then
    ok "[2a] -k <keyfile> encrypt matches fixture ciphertext"
else
    bad "[2a] -k <keyfile> encrypt"
fi

if ./encrp.py decrypt -i "$FIXTURE/encrypted/SAMPLE2.TXT" -o "$TMP/d2.txt" \
        --key-file "$PASS_FILE" && \
   cmp -s "$TMP/d2.txt" "$FIXTURE/original/SAMPLE2.TXT"; then
    ok "[2b] --key-file decrypt matches fixture original"
else
    bad "[2b] --key-file decrypt"
fi

# --- [3] env vars: ENC_IN_FILE / ENC_OUT_FILE / ENC_KEY_FILE -----------------
if ENC_IN_FILE="$FIXTURE/original/SAMPLE3.TXT" ENC_OUT_FILE="$TMP/e3.crp" \
        ENC_KEY_FILE="$PASS_FILE" ./encrp.py encrypt && \
   cmp -s "$TMP/e3.crp" "$FIXTURE/encrypted/SAMPLE3.TXT"; then
    ok "[3a] ENC_IN_FILE/ENC_OUT_FILE/ENC_KEY_FILE encrypt"
else
    bad "[3a] env-var-only encrypt"
fi

if ENC_IN_FILE="$FIXTURE/encrypted/SAMPLE3.TXT" ENC_OUT_FILE="$TMP/d3.txt" \
        ENC_KEY_FILE="$PASS_FILE" ./encrp.py decrypt && \
   cmp -s "$TMP/d3.txt" "$FIXTURE/original/SAMPLE3.TXT"; then
    ok "[3b] env-var-only decrypt round-trips"
else
    bad "[3b] env-var-only decrypt"
fi

# --- [4] ENC_KEY_TEXT wins over ENC_KEY_FILE ---------------------------------
if ENC_IN_FILE="$FIXTURE/original/SAMPLE4.TXT" ENC_OUT_FILE="$TMP/e4.crp" \
        ENC_KEY_FILE=/nonexistent/key/file \
        ENC_KEY_TEXT="$(head -n1 "$PASS_FILE")" ./encrp.py encrypt && \
   cmp -s "$TMP/e4.crp" "$FIXTURE/encrypted/SAMPLE4.TXT"; then
    ok "[4] ENC_KEY_TEXT overrides ENC_KEY_FILE (even when bogus)"
else
    bad "[4] ENC_KEY_TEXT precedence"
fi

# --- [5] CLI -k overrides ENC_KEY_FILE ---------------------------------------
if ENC_KEY_FILE=/nonexistent/key/file \
        ./encrp.py encrypt -i "$FIXTURE/original/SAMPLE5.TXT" -o "$TMP/e5.crp" \
        -k "$(head -n1 "$PASS_FILE")" && \
   cmp -s "$TMP/e5.crp" "$FIXTURE/encrypted/SAMPLE5.TXT"; then
    ok "[5] CLI -k overrides ENC_KEY_FILE"
else
    bad "[5] CLI flag over env var"
fi

# --- [6] CLI -i overrides ENC_IN_FILE ----------------------------------------
if ENC_IN_FILE="$FIXTURE/original/SAMPLE1.TXT" ENC_OUT_FILE="$TMP/e6.crp" \
        ENC_KEY_FILE="$PASS_FILE" \
        ./encrp.py encrypt -i "$FIXTURE/original/SAMPLE2.TXT" && \
   cmp -s "$TMP/e6.crp" "$FIXTURE/encrypted/SAMPLE2.TXT"; then
    ok "[6] CLI -i overrides ENC_IN_FILE"
else
    bad "[6] -i over ENC_IN_FILE"
fi

# --- [7] no key source at all -> clean error ---------------------------------
if ! env -u ENC_KEY_TEXT -u ENC_KEY_FILE \
        ./encrp.py encrypt -i "$FIXTURE/original/SAMPLE1.TXT" -o "$TMP/e7.crp" \
        </dev/null >/dev/null 2>&1; then
    ok "[7] missing key source exits non-zero with an error"
else
    bad "[7] missing key source should fail"
fi

# --- [8] wrong password via key file still produces different output ---------
if ENC_IN_FILE="$FIXTURE/encrypted/SAMPLE1.TXT" ENC_OUT_FILE="$TMP/d8.txt" \
        ENC_KEY_TEXT="abcdefghij987654" ./encrp.py decrypt 2>/dev/null; then
    if cmp -s "$TMP/d8.txt" "$FIXTURE/original/SAMPLE1.TXT"; then
        bad "[8] wrong password unexpectedly recovered plaintext"
    else
        ok "[8] wrong password gives unrecoverable output"
    fi
else
    bad "[8] decrypt with wrong password errored unexpectedly"
fi

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]