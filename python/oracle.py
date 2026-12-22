"""The Oil-and-Vinegar game: a fresh key, a message, and a verifier that checks one signature.

Every game makes a new key and a new message. Your program gets only the public part: the
public map P, the message and its target (the message hash). It must return a signature s
with P(s) = target. The private key is never shown.

- balanced: v = o = 6 vinegar and oil variables, n = 12.
- unbalanced: v = 8, o = 6, n = 14. More vinegar than oil, as in the lab's fixed version.

This file is a separate Python version of the scheme in the lab's src/uov.ts. It uses only the
Python standard library. It is a toy for this classroom game, not a signature scheme to use.
"""

import secrets
from collections import namedtuple

EXERCISES = ("balanced", "unbalanced")
PARAMS = {"balanced": (6, 6), "unbalanced": (8, 6)}  # (v, o)
INFO_LIMIT = 8
MESSAGE_PREFIX = "forge me "

Key = namedtuple("Key", "v o F S P")
Result = namedtuple("Result", "won title detail")

# GF(256) with the AES polynomial x^8 + x^4 + x^3 + x + 1, built from the generator 3.
_EXP = [0] * 510
_LOG = [0] * 256
_value = 1
for _power in range(255):
    _EXP[_power] = _EXP[_power + 255] = _value
    _LOG[_value] = _power
    _value ^= ((_value << 1) ^ (0x11B if _value & 0x80 else 0))


def gf_mul(a, b):
    """a times b in GF(256)."""
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _is_invertible(M):
    rows = [list(row) for row in M]
    n = len(rows)
    for c in range(n):
        p = next((r for r in range(c, n) if rows[r][c]), None)
        if p is None:
            return False
        rows[c], rows[p] = rows[p], rows[c]
        for r in range(c + 1, n):
            if rows[r][c]:
                f = gf_mul(rows[r][c], _EXP[255 - _LOG[rows[c][c]]])
                rows[r] = [x ^ gf_mul(f, y) for x, y in zip(rows[r], rows[c])]
    return True


def compose(Q, S):
    """The upper-triangular coefficients of Q(S·y): substitute x_i = sum_a S[i][a]·y_a."""
    n = len(S)
    R = [[0] * n for _ in range(n)]
    for i in range(n):
        for j in range(i, n):
            if Q[i][j] == 0:
                continue
            for a in range(n):
                left = gf_mul(Q[i][j], S[i][a])
                if left == 0:
                    continue
                for b in range(n):
                    term = gf_mul(left, S[j][b])
                    if term:
                        R[min(a, b)][max(a, b)] ^= term
    return R


def keygen(v, o):
    """A central map F with no oil x oil terms, a secret invertible S, and the public map P = F(S·y)."""
    n = v + o
    F = []
    for _ in range(o):
        Q = [[0] * n for _ in range(n)]
        for i in range(n):
            for j in range(i, n):
                Q[i][j] = 0 if (i >= v and j >= v) else secrets.randbelow(256)
        F.append(Q)
    while True:
        S = [[secrets.randbelow(256) for _ in range(n)] for _ in range(n)]
        if _is_invertible(S):
            break
    return Key(v, o, F, S, [compose(Q, S) for Q in F])


def evaluate(Q, x):
    """sum over i <= j of Q[i][j]·x_i·x_j."""
    total = 0
    for i in range(len(x)):
        for j in range(i, len(x)):
            total ^= gf_mul(Q[i][j], gf_mul(x[i], x[j]))
    return total


def fnv1a_32(data):
    """FNV-1a with 32 bits, the hash that the lab's message map is built on."""
    h = 0x811C9DC5
    for byte in data:
        h = ((h ^ byte) * 0x01000193) % 2**32
    return h


def hash_message(message, o):
    """The lab's toy message map (not a cryptographic hash): text -> o field elements."""
    out = [0] * o
    h = 0x811C9DC5
    for i, character in enumerate(message):
        h = ((h ^ ord(character)) * 0x01000193) % 2**32
        out[i % o] ^= h & 0xFF
    for r in range(o):
        h = ((h ^ ((r + 1) * 0x9E3779B1) % 2**32) * 0x01000193) % 2**32
        out[r] ^= h & 0xFF
    return out


def _hex(values):
    return " ".join(f"{value:02x}" for value in values)


def judge(signature, key, message):
    """Check one signature with the public key, and say what happened."""
    target = hash_message(message, key.o)
    values = [evaluate(Q, list(signature)) for Q in key.P]
    held = sum(value == wanted for value, wanted in zip(values, target))
    if values == target:
        return Result(True, "Forged signature accepted",
                      f"The lab's verifier accepted your signature on \"{message}\" with this game's public key "
                      f"(v = {key.v}, o = {key.o}). The private key was never used.")
    return Result(False, "The verifier rejected this signature",
                  f"{held} of the {key.o} public equations hold. P(s) is {_hex(values)}, "
                  f"but the target of \"{message}\" is {_hex(target)}.")


def new_message():
    return MESSAGE_PREFIX + secrets.token_hex(4)


class Game:
    """One fresh game. Your program receives this object as `oracle`."""

    def __init__(self, exercise, key=None, message=None):
        if exercise not in EXERCISES:
            raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
        self._key = key or keygen(*PARAMS[exercise])
        self._message = message or new_message()
        self._calls = 0

    def info(self, *arguments):
        """The public facts: n, v, o, the public map P, the message and its target."""
        # The same order as on the page: the call is counted first, then its argument is checked.
        self._calls += 1
        if self._calls > INFO_LIMIT:
            raise RuntimeError(f"This game allows at most {INFO_LIMIT} calls to its public helper oracles.")
        # The page receives info(), info(None), info([]) and info(()) alike: no argument.
        if arguments not in ((), (None,), ([],), ((),)):
            raise ValueError("Call oracle.info() with nothing between the parentheses.")
        key = self._key
        return {
            "n": key.v + key.o,
            "v": key.v,
            "o": key.o,
            "P": [[list(row) for row in Q] for Q in key.P],
            "message": self._message,
            "target": bytes(hash_message(self._message, key.o)),
        }

    def finish(self, answer):
        n = self._key.v + self._key.o
        if not isinstance(answer, bytes):
            raise TypeError(f"forge(oracle) must return the signature as bytes: {n} numbers from 0 to 255, "
                            "one for each variable. For a list s, return bytes(s).")
        if len(answer) != n:
            raise ValueError(f"Wrong length: the signature must have exactly {n} bytes, one for each of the "
                             f"{n} variables, but it has {len(answer)}.")
        return judge(answer, self._key, self._message)


def create_game(exercise):
    return Game(exercise)
