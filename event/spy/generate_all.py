"""
TinkerHub CTF - SHADOWLINE prerequisite challenge files.

Regenerates every downloadable file for the spy-story prerequisite
challenges, deterministically, straight into webapp/static/challenges/.
Organizer-only script - not shown to participants. Standard library only.

    python3 spy/generate_all.py

Phase 1:
  intercepted_transmission.txt  - The Agent's Cipher (ROT13, then Base64)
"""
import base64
import codecs
import os
import textwrap

OUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "webapp", "static", "challenges")

FLAG_CIPHER = "flag{tw0_l4y3rs_0f_d1sgu1s3}"

# Wren's message. Encoded as: ROT13 first, then Base64 (so players must undo
# Base64 first, then ROT13).
TRANSMISSION = f"""\
Kestrel, this is Wren.

TinkerCorp moves its backup drives every Thursday at 02:00 through the
loading dock. The night guard spends that hour losing at chess to the
vending machine. The vending machine is winning.

Proof this channel is clean: {FLAG_CIPHER}

Burn after reading. Actually, don't. The smoke alarm is the only thing in
this building that works.

- W
"""


def encode_transmission(message):
    rotated = codecs.encode(message, "rot13")
    packed = base64.b64encode(rotated.encode()).decode()
    return "\n".join(textwrap.wrap(packed, 64)) + "\n"


def make_cipher_challenge():
    path = os.path.join(OUT_DIR, "intercepted_transmission.txt")
    with open(path, "w", encoding="ascii", newline="\n") as f:
        f.write(encode_transmission(TRANSMISSION))
    print(f"wrote {os.path.normpath(path)}")


if __name__ == "__main__":
    os.makedirs(OUT_DIR, exist_ok=True)
    make_cipher_challenge()
