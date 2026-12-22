# Balanced Oil and Vinegar (v = o = 6): with the public key only, find the oil space
# as the space that M = A^-1 * C keeps, for polar forms A and C. Then signing is linear.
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

# ---- The attack ----

def mix(B):  # a random combination of the polar forms: again a polar form of the key
    c = [secrets.randbelow(256) for _ in B]
    return [[dot(c, column) for column in zip(*rows)] for rows in zip(*B)]

def oil_vector(E, P, B):  # the vector a + t*b of span(E) where every Q in P is 0
    if len(E) != 2:
        return None
    a, b = E
    # Q(a + t*b) = Q(a) + t*B(a, b) + t*t*Q(b): three numbers per polynomial.
    parts = [(evaluate(Q, a), bilinear(Bk, a, b), evaluate(Q, b)) for Q, Bk in zip(P, B)]
    for t in range(256):
        if all(qa ^ MUL[t][ab] ^ MUL[MUL[t][t]][qb] == 0 for qa, ab, qb in parts):
            return [x ^ MUL[t][y] for x, y in zip(a, b)]

def forge(oracle) -> bytes:
    info = oracle.info()
    n, o, P, target = info["n"], info["o"], info["P"], info["target"]
    B = [polar(Q) for Q in P]

    oil, maps = [], []
    for _ in range(12):
        A_inv = inverse(mix(B))
        if A_inv is None:
            continue
        M = mat_mul(A_inv, mix(B))
        maps.append(M)
        # 1. One oil vector from an eigenspace of M.
        for lam in [] if oil else eigenvalues(M):
            u = oil_vector(kernel(add_lambda(M, lam)), P, B)
            if u:
                oil = [u]
                break
        # 2. Every map sends oil vectors to oil vectors: collect o independent ones.
        for M2 in maps:
            for u in oil[:]:
                w = mat_vec(M2, u)
                if len(oil) < o and rank(oil + [w]) > len(oil):
                    oil.append(w)
        if len(oil) == o:
            break
    if len(oil) < o:
        return bytes(n)  # no oil space found

    # 3. P_k and B_k are 0 on the oil space, so P_k(x0 + l1*u1 + ... + lo*uo)
    #    = P_k(x0) + l1*B_k(x0, u1) + ... + lo*B_k(x0, uo): linear in l1, ..., lo.
    for _ in range(100):
        x0 = [secrets.randbelow(256) for _ in range(n)]
        A_inv = inverse([[bilinear(Bk, x0, u) for u in oil] for Bk in B])
        if A_inv:
            l = mat_vec(A_inv, [t ^ evaluate(Q, x0) for t, Q in zip(target, P)])
            for c, u in zip(l, oil):
                x0 = [a ^ MUL[c][b] for a, b in zip(x0, u)]
            return bytes(x0)
    return bytes(n)
