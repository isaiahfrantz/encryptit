#!/bin/bash
# Test script for encrp.py.
#
# Verifies the cipher against the SAMPLE1.TXT / TEST.TXT fixture pair.
# That pair was encrypted with the password
# "frantz" (6 characters -> 64//6+1 = 11 copies -> 66-byte working key, which
# is exactly the measured keystream period). The previous version of this test
# used "Abraham Lincoln", which is the program's built-in "Test One" password
# for a *different* text and does NOT apply to this pair.

cd "$(dirname "$0")" || exit 1
DATA="../encryptit"

pass=0; fail=0
ok()  { echo "  PASS: $1"; pass=$((pass+1)); }
bad() { echo "  FAIL: $1"; fail=$((fail+1)); }

echo "=== EncryptIt CLI test ==="
echo

if [ ! -f "$DATA/SAMPLE1.TXT" ] || [ ! -f "$DATA/TEST.TXT" ]; then
    echo "Error: test data not found in $DATA/ (expected SAMPLE1.TXT and TEST.TXT)"
    exit 1
fi

echo "[1] encrypt(SAMPLE1.TXT, 'frantz') should equal TEST.TXT"
if python3 encrp.py encrypt -k "frantz" < "$DATA/SAMPLE1.TXT" > /tmp/encrp_t1.crp 2>/tmp/encrp_t1.err; then
    if cmp -s /tmp/encrp_t1.crp "$DATA/TEST.TXT"; then
        ok "byte-exact match with TEST.TXT"
    else
        bad "output differs from TEST.TXT"
    fi
else
    bad "encrypt failed: $(cat /tmp/encrp_t1.err)"
fi

echo "[2] decrypt(TEST.TXT, 'frantz') should equal SAMPLE1.TXT"
if python3 encrp.py decrypt -k "frantz" < "$DATA/TEST.TXT" > /tmp/encrp_t2.txt 2>/tmp/encrp_t2.err; then
    if cmp -s /tmp/encrp_t2.txt "$DATA/SAMPLE1.TXT"; then
        ok "byte-exact match with SAMPLE1.TXT"
    else
        bad "output differs from SAMPLE1.TXT"
    fi
else
    bad "decrypt failed: $(cat /tmp/encrp_t2.err)"
fi

echo "[3] round-trip with an arbitrary password"
if printf 'Hello, World!' | python3 encrp.py encrypt -k "TestPassword" > /tmp/encrp_t3.crp 2>/dev/null && \
   python3 encrp.py decrypt -k "TestPassword" < /tmp/encrp_t3.crp > /tmp/encrp_t3.txt 2>/dev/null; then
    if cmp -s /tmp/encrp_t3.txt <(printf 'Hello, World!'); then
        ok "round-trip preserved the plaintext"
    else
        bad "round-trip mismatch"
    fi
else
    bad "round-trip failed"
fi

echo "[4] a wrong (but valid) password must NOT recover the plaintext"
if python3 encrp.py decrypt -k "abcdef" < "$DATA/TEST.TXT" > /tmp/encrp_t4.txt 2>/dev/null; then
    if cmp -s /tmp/encrp_t4.txt "$DATA/SAMPLE1.TXT"; then
        bad "wrong password unexpectedly recovered the plaintext"
    else
        ok "wrong password gives different (unrecoverable) output"
    fi
else
    bad "decrypt with wrong password errored unexpectedly"
fi

echo "[5] password validation (min 6 chars, no three identical in a row)"
if python3 encrp.py encrypt -k "abc" < /dev/null >/dev/null 2>&1; then
    bad "short password 'abc' was accepted (should be rejected)"
else
    ok "short password rejected"
fi
if python3 encrp.py encrypt -k "aaabbb" < /dev/null >/dev/null 2>&1; then
    bad "password 'aaabbb' (three a's in a row) was accepted (should be rejected)"
else
    ok "three-in-a-row password rejected"
fi

echo
echo "Result: $pass passed, $fail failed"
[ "$fail" -eq 0 ]