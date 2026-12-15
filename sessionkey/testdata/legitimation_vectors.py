"""Write testdata/legitimation.json: V1 legitimation blobs from the Python s7commplus client.

The os.urandom results are recorded in request order, so the Go test can replay them.

    python sessionkey/testdata/legitimation_vectors.py > sessionkey/testdata/legitimation.json
"""

import json
import os
import random
import sys
from unittest import mock

from s7commplus.v1_session_key.keys import KeyFamily, get_public_key
from s7commplus.v1_session_key.legitimation import solve_legitimate_challenge_real_plc

rng = random.Random(1)
cases = []
for family, fingerprint, password in (
    ("S7_1500", "00:0448ACCBD5A0BFD2", "secret"),
    ("S7_1200", "01:A95850575DF7B3DE", ""),
    ("S7_1500", "00:E69E7A996524AFAC", "pässwörd"),
):
    challenge = rng.randbytes(20)
    session_key = rng.randbytes(24)
    entropy: list[str] = []

    def urandom(n: int) -> bytes:
        value = rng.randbytes(n)
        entropy.append(value.hex())
        return value

    with mock.patch.object(os, "urandom", urandom):
        blob = solve_legitimate_challenge_real_plc(
            challenge, get_public_key(fingerprint), KeyFamily[family], session_key, password
        )
    cases.append(
        {"fingerprint": fingerprint, "password": password, "challenge": challenge.hex(), "session_key": session_key.hex(),
         "entropy": entropy, "blob": blob.hex()}
    )
json.dump(cases, sys.stdout, indent=1)
sys.stdout.write("\n")
