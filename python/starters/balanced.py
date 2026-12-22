# Balanced Oil and Vinegar: v = o = 6, so n = 12 variables over GF(256).
# Forge a signature on this game's message with the public key alone.
# The helpers do the arithmetic in the field and with matrices. Your work is forge() at the end.
import secrets

# ---- Arithmetic in GF(256) ----
# A field element is a number 0..255. Adding is XOR (a ^ b); minus is the same as plus.
# MUL[a][b] is a times b, with the AES polynomial, as in the lab.
EXP, LOG = [0] * 510, [0] * 256
e = 1
for i in range(255):
    EXP[i] = EXP[i + 255] = e
    LOG[e] = i
    e ^= (e << 1) ^ (0x11B if e & 0x80 else 0)  # e times 3
MUL = [[0] * 256] + [[0] + [EXP[LOG[a] + LOG[b]] for b in range(1, 256)] for a in range(1, 256)]

# ---- Vectors (lists) and matrices (lists of rows) ----

def dot(u, v):
    s = 0
    for a, b in zip(u, v):
        s ^= MUL[a][b]
    return s

def mat_vec(M, x):  # M*x
    return [dot(row, x) for row in M]

def mat_mul(A, B):  # A*B
    return [[dot(row, c) for c in zip(*B)] for row in A]

def add_lambda(M, lam):  # M + lam*I
    return [[a ^ lam if i == j else a for j, a in enumerate(r)] for i, r in enumerate(M)]

def reduce(rows, width):  # Gauss-Jordan on the first `width` columns: (rows, pivot columns)
    rows, pivots = [list(r) for r in rows], []
    for c in range(width):
        r = len(pivots)
        p = next((i for i in range(r, len(rows)) if rows[i][c]), None)
        if p is None:
            continue
        rows[r], rows[p] = rows[p], rows[r]
        f = MUL[EXP[255 - LOG[rows[r][c]]]]
        rows[r] = [f[a] for a in rows[r]]
        for i in range(len(rows)):
            if i != r and rows[i][c]:
                f = MUL[rows[i][c]]
                rows[i] = [a ^ f[b] for a, b in zip(rows[i], rows[r])]
        pivots.append(c)
    return rows, pivots

def rank(vectors):  # how many of the vectors are linearly independent
    return len(reduce(vectors, len(vectors[0]))[1])

def inverse(M):  # the inverse of M, or None if it has none
    n = len(M)
    rows, pivots = reduce([list(r) + [int(i == j) for j in range(n)] for i, r in enumerate(M)], n)
    return [r[n:] for r in rows] if len(pivots) == n else None

def kernel(M):  # a basis of all x with M*x = 0 (empty if only x = 0)
    n = len(M[0])
    rows, pivots = reduce(M, n)
    row_of = {c: i for i, c in enumerate(pivots)}  # each free column f gives one x
    return [[rows[row_of[c]][f] if c in row_of else int(c == f) for c in range(n)]
            for f in range(n) if f not in row_of]

def eigenvalues(M):  # the lam in GF(256) for which M + lam*I has no inverse
    # r, M*r, M*M*r, ... for a random r are dependent; the relation's roots hold them all.
    K = [[secrets.randbelow(256) for _ in M]]
    for _ in M:
        K.append(mat_vec(M, K[-1]))
    c = kernel(list(zip(*K)))[0]
    found = []
    for lam in range(256):
        value = 0
        for ci in reversed(c):
            value = MUL[value][lam] ^ ci
        if value == 0 and rank(add_lambda(M, lam)) < len(M):
            found.append(lam)
    return found

# ---- The public key ----
# P[k][i][j] is the number in front of x_i*x_j in public polynomial k (i <= j).

def evaluate(Q, x):  # one public polynomial at the vector x
    s = 0
    for i, xi in enumerate(x):
        for j in range(i, len(x)):
            s ^= MUL[Q[i][j]][MUL[xi][x[j]]]
    return s

def polar(Q):  # the matrix B with bilinear(B, x, y) = Q(x + y) + Q(x) + Q(y)
    n = len(Q)
    return [[0 if i == j else Q[min(i, j)][max(i, j)] for j in range(n)] for i in range(n)]

def bilinear(B, x, y):  # x*B*y
    return dot(x, mat_vec(B, y))

# ---- Your program ----

def forge(oracle) -> bytes:
    info = oracle.info()
    n, o, P = info["n"], info["o"], info["P"]  # o public polynomials in n variables
    target = info["target"]                     # the message hash: o field elements
    B = [polar(Q) for Q in P]                   # the polar form of each public polynomial
    print("message:", info["message"], "  target:", target.hex())

    # TODO: find o independent oil vectors. An oil vector u makes every public polynomial 0:
    # evaluate(Q, u) == 0 for every Q in P. Then use them to find a signature s with
    # evaluate(P[k], s) == target[k] for every k, and return bytes(s).
    # For now this returns n zero bytes. Every public polynomial is 0 there, so it is rejected.
    return bytes(n)
