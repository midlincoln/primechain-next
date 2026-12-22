#!/usr/bin/env python3
"""Builds site/puzzles-lattice.html: lattices, LWE, ML-KEM and ML-DSA, with practice in the browser."""
import itertools
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402


def dot(u, v):
    return sum(a * b for a, b in zip(u, v))


def gauss(b1, b2):
    """Gauss–Lagrange reduction in 2D; returns the reduced basis and the steps (m, new vector)."""
    steps = []
    if dot(b1, b1) > dot(b2, b2):
        b1, b2 = b2, b1
    while True:
        m = round(dot(b1, b2) / dot(b1, b1))
        b2 = (b2[0] - m * b1[0], b2[1] - m * b1[1])
        steps.append((b1, m, b2))
        if dot(b2, b2) >= dot(b1, b1):
            return b1, b2, steps
        b1, b2 = b2, b1


def shortest(b1, b2, r=60):  # brute force over small coefficients, for checking
    best = None
    for i, j in itertools.product(range(-r, r + 1), repeat=2):
        if (i, j) != (0, 0):
            v = (i * b1[0] + j * b2[0], i * b1[1] + j * b2[1])
            best = dot(v, v) if best is None else min(best, dot(v, v))
    return best


def nm(x):  # a number with a typographic minus
    return str(x).replace("-", "−")


def vec(v):
    return f"({nm(v[0])}, {nm(v[1])})"


# A 2D lattice: the good basis u, v and a bad basis b1 = 5u + 3v, b2 = 3u + 2v of the same lattice.
U, V = (3, 1), (-1, 2)
DET = U[0] * V[1] - U[1] * V[0]
assert DET == 7
B1 = (5 * U[0] + 3 * V[0], 5 * U[1] + 3 * V[1])
B2 = (3 * U[0] + 2 * V[0], 3 * U[1] + 2 * V[1])
assert (2 * B1[0] - 3 * B2[0], 2 * B1[1] - 3 * B2[1]) == U and (-3 * B1[0] + 5 * B2[0], -3 * B1[1] + 5 * B2[1]) == V
assert (B1, B2) == ((12, 11), (7, 7)) and B1[0] * B2[1] - B1[1] * B2[0] == DET  # 5·2 − 3·3 = 1: same lattice
r1, r2, STEPS = gauss(B1, B2)
assert (r1, r2) == ((1, -2), (-3, -1)) and len(STEPS) == 3
assert shortest(B1, B2) == dot(r1, r1) == 5 and dot(r2, r2) == 10
assert [m for _, m, _ in STEPS] == [2, -3, 1]
step_rows = "".join(
    f"<tr><td>{vec(a)}</td><td>{dot(a, a)}</td><td>{nm(m)}</td><td>{vec(c)}</td><td>{dot(c, c)}</td></tr>" for a, m, c in STEPS)
# Try it: (5, 8), (8, 13) has determinant 1, so the lattice is all of Z^2 and the shortest length is 1.
t1, t2, TSTEPS = gauss((5, 8), (8, 13))
assert 5 * 13 - 8 * 8 == 1 and dot(t1, t1) == 1 and dot(t2, t2) == 1
tstep_text = "; ".join(f"{vec(c)} with m = {nm(m)}" for a, m, c in TSTEPS)

# Learning with errors: q = 17, n = 2, secret s = (3, 5), four equations, errors 1, −1, 0, 1.
Q, S = 17, (3, 5)
A = [(2, 7), (9, 4), (5, 13), (11, 1)]
E = [1, -1, 0, 1]
B = [(dot(a, S) + e) % Q for a, e in zip(A, E)]
B0 = [dot(a, S) % Q for a in A]
assert B == [8, 12, 12, 5] and B0 == [7, 13, 12, 4]


def solve2(b):  # the first two equations, solved mod Q as if there were no errors (Cramer's rule)
    d = (A[0][0] * A[1][1] - A[0][1] * A[1][0]) % Q
    di = pow(d, -1, Q)
    return ((b[0] * A[1][1] - A[0][1] * b[1]) * di % Q, (A[0][0] * b[1] - A[1][0] * b[0]) * di % Q)


assert solve2(B0) == S
WRONG = solve2(B)
assert WRONG != S and WRONG == (13, 12)
wrong_res = [(bi - dot(a, WRONG) + Q // 2) % Q - Q // 2 for a, bi in zip(A, B)]  # centred, −8 to 8
assert wrong_res == [0, 0, -5, 3]
FITS = [t for t in itertools.product(range(Q), repeat=2)
        if all((bi - dot(a, t)) % Q in (0, 1, Q - 1) for a, bi in zip(A, B))]
assert FITS == [S]
eq_rows = "".join(f"<tr><td>{a[0]}·s₁ + {a[1]}·s₂ + e{i}</td><td>{b0}</td><td>{e:+d}</td><td><strong>{b}</strong></td></tr>"
                  for i, (a, b0, e, b) in enumerate(zip(A, B0, E, B), 1)).replace("e1<", "e₁<").replace("e2<", "e₂<").replace("e3<", "e₃<").replace("e4<", "e₄<")

# Regev's encryption of one bit with this key: add up rows 1, 3, 4, and q/2 = 8 for a 1.
HALF = Q // 2
assert HALF == 8
rows = [0, 2, 3]
UU = tuple(sum(A[i][j] for i in rows) % Q for j in range(2))
VV = (sum(B[i] for i in rows) + HALF) % Q
assert UU == (1, 4) and VV == 16
D = (VV - dot(UU, S)) % Q
assert D == 10 and sum(E[i] for i in rows) + HALF == D and Q // 4 < D < 3 * Q / 4
# Try it: rows 2 and 3, bit 0.
trows = [1, 2]
TU = tuple(sum(A[i][j] for i in trows) % Q for j in range(2))
TV = sum(B[i] for i in trows) % Q
TD = (TV - dot(TU, S)) % Q
assert TU == (14, 0) and TV == 7 and TD == 16 and not (Q / 4 < TD < 3 * Q / 4)

LWE_SIZES = [4, 6, 8]
lwe_opts = "".join(f'<option value="{n}"{" selected" if n == 6 else ""}>n = {n}</option>' for n in LWE_SIZES)

article = f'''<div class="article">
<h1>Lattices: ML-KEM and ML-DSA</h1>
<p class="lead">A lattice is a grid of points in many dimensions. Finding a short vector in it is easy with a good description of the grid and seems very hard with a bad one, even for a quantum computer. In 2024 NIST standardised two schemes built on this: ML-KEM (Kyber) for agreeing on keys and ML-DSA (Dilithium) for signatures. PrimeChain’s hybrid addresses (pchy2_) sign with ML-DSA-65 together with Ed448.</p>


<div class="new"><h3>On this page</h3>
<p><a href="#lattice">Lattices and bases</a> · <a href="#reduce">Short vectors and reduction</a> · <a href="#lwe">Learning with errors</a> · <a href="#regev">Encrypting with LWE</a> · <a href="#mlkem">ML-KEM and ML-DSA</a> · <a href="#why">Why it is believed secure</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="lattice">Lattices and bases</h2>
<p>Take a few vectors b₁, …, b<sub>n</sub> in n-dimensional space. The <em>lattice</em> they span is every combination c₁b₁ + … + c<sub>n</sub>b<sub>n</sub> with whole numbers c<sub>i</sub>: a regular grid of points. The vectors are a <em>basis</em> of the lattice.</p>
<p>The same lattice has many bases. In two dimensions, u = {vec(U)} and v = {vec(V)} span a lattice; so do b₁ = 5u + 3v = <strong>{vec(B1)}</strong> and b₂ = 3u + 2v = <strong>{vec(B2)}</strong>, because the change of basis has determinant 5·2 − 3·3 = 1 and so can be undone with whole numbers (u = 2b₁ − 3b₂, v = −3b₁ + 5b₂). Both bases span the same points; the area of one grid cell, |det| = {DET}, is the same too.</p>
<p>u and v are short and nearly at right angles: a <em>good</em> basis. b₁ and b₂ are long and point almost the same way: a <em>bad</em> one. With the good basis, questions about the lattice are easy. With the bad one, in hundreds of dimensions, they seem hopeless. Lattice cryptography gives the bad basis (or something like it) to the public and keeps the good one secret.</p>

<h2 id="reduce">Short vectors and reduction</h2>
<p>The <em>shortest vector problem</em> (SVP): given a basis, find the shortest nonzero point of the lattice. Turning a bad basis into a good one is called <em>reduction</em>.</p>
<p>In two dimensions it is easy and exact: the method of Lagrange (1773) and Gauss (1801), which is Euclid’s algorithm for vectors. Keep b₁ the shorter of the two; subtract from b₂ the whole multiple m of b₁ that brings it closest to zero (m is ⟨b₁, b₂⟩/⟨b₁, b₁⟩, rounded); if b₂ is now shorter, swap and repeat. When nothing gets shorter, b₁ is a shortest vector.</p>
<div class="ex"><h4>Worked example</h4>
<p>Start from b₁ = {vec(B1)} (length² 265) and b₂ = {vec(B2)} (length² 98). The second is shorter, so it goes first.</p>
<div style="overflow-x: auto"><table class="ladder">
<tr><th>shorter vector a</th><th>length²</th><th>m</th><th>other − m·a</th><th>length²</th></tr>
{step_rows}
</table></div>
<p>In the last step (−3, −1) is not shorter than (1, −2), so the method stops: <strong>(1, −2)</strong>, of length √5, is a shortest vector (it is −v), and (−3, −1) = −u is the second basis vector. The good basis is back.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Reduce the basis (5, 8), (8, 13). What lattice is it?</p>
<details><summary>Answer</summary><p>The steps give {tstep_text}. The result is {vec(t1)} and {vec(t2)}, both of length 1: the lattice is every point with whole coordinates, because det = 5·13 − 8·8 = 1. (These are Fibonacci numbers, the slowest case for Euclid’s algorithm.)</p></details>
</div>
<p>In more dimensions there is no such exact shortcut. The LLL algorithm (Lenstra, Lenstra and Lovász, 1982) runs in polynomial time and finds a vector at most 2<sup>(n−1)/2</sup> times longer than the shortest; in practice it does much better, but its guarantee still worsens exponentially with n. BKZ (Schnorr, 1987; Schnorr and Euchner, 1994) does better by solving SVP exactly in blocks of β dimensions, at a cost that grows exponentially in β. Every known method, classical or quantum, needs time exponential in the dimension to get within a small factor of the shortest vector. The security of the schemes below is set by estimating the block size β an attack would need.</p>

<h2 id="lwe">Learning with errors</h2>
<p>Cryptography rarely asks for shortest vectors directly. It uses a problem that is easier to state, <em>learning with errors</em> (LWE, Regev 2005): a secret vector s with n entries mod q; many random vectors a<sub>i</sub>; and for each, the number</p>
<p style="text-align:center"><strong>b<sub>i</sub> = a<sub>i</sub> · s + e<sub>i</sub> (mod q),</strong></p>
<p>where e<sub>i</sub> is a small random error. Given the a<sub>i</sub> and b<sub>i</sub>, find s. In matrix form, b = A·s + e.</p>
<p>Without the errors this is a system of linear equations, solved by Gaussian elimination in a moment. The small errors make it a lattice problem: A·s is a point of a lattice, b is a point near it, and finding the nearby lattice point is like finding a short vector.</p>
<div class="ex"><h4>Worked example</h4>
<p>q = {Q}, n = 2, secret s = {vec(S)}. Four equations, errors of −1, 0 or 1:</p>
<div style="overflow-x: auto"><table class="ladder">
<tr><th>equation</th><th>a·s mod 17</th><th>error</th><th>b</th></tr>
{eq_rows}
</table></div>
<p>Without errors, the first two equations would give s at once: 2s₁ + 7s₂ ≡ 7 and 9s₁ + 4s₂ ≡ 13 have the single solution (3, 5). With the published b, the same elimination on 2s₁ + 7s₂ ≡ 8 and 9s₁ + 4s₂ ≡ 12 gives <strong>{vec(WRONG)}</strong>, which fits those two exactly but leaves remainders −5 and 3 in the other two: too big to be errors. Elimination spreads the small errors into large ones.</p>
<p>What works here is trying all 17² = 289 candidates: only {vec(S)} fits all four equations with errors in {{−1, 0, 1}}. With n = 256 and q in the thousands, there are q<sup>256</sup> candidates; the best attacks are lattice reduction, and they are still exponential.</p>
</div>
<p>Real schemes take s small too (coefficients between −3 and 3 in ML-KEM). That is as hard as LWE with a random s (Applebaum, Cash, Peikert and Sahai, 2009), and it makes keys smaller.</p>

<h2 id="regev">Encrypting with LWE</h2>
<p>Regev’s scheme, the ancestor of ML-KEM. The public key is (A, b = A·s + e); the secret key is s. To encrypt one bit, pick a random set of rows and add them up: u = the sum of their a<sub>i</sub>, and v = the sum of their b<sub>i</sub>, plus ⌊q/2⌋ if the bit is 1. To decrypt, compute</p>
<p style="text-align:center"><strong>v − u · s = (sum of the chosen errors) + (0 or ⌊q/2⌋) (mod q).</strong></p>
<p>The errors are small, so the result is near 0 for a 0 and near q/2 for a 1. Without s, (u, v) looks like random numbers: telling which is LWE again.</p>
<div class="ex"><h4>Worked example</h4>
<p>With the key above, encrypt a 1 using rows 1, 3 and 4: u = (2, 7) + (5, 13) + (11, 1) = (18, 21) ≡ <strong>{vec(UU)}</strong>, and v = 8 + 12 + 5 + 8 = 33 ≡ <strong>{VV}</strong> (mod 17).</p>
<p>Decrypt: u · s = 1·3 + 4·5 = 23 ≡ 6, and v − 6 = <strong>{D}</strong>. That is 8 + 2, the errors of rows 1, 3, 4 (1 + 0 + 1) added to 8. It lies between q/4 and 3q/4, so the bit is 1.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Decrypt u = {vec(TU)}, v = {TV} with s = {vec(S)}.</p>
<details><summary>Answer</summary><p>u · s = 14·3 + 0·5 = 42 ≡ 8, and v − 8 = −1 ≡ {TD}: close to 0 (it is the error −1 + 0 of rows 2 and 3, which were added up). The bit is 0.</p></details>
</div>
<p>Decryption works only while the errors add up to less than q/4. Too much noise and the bit flips. Real schemes choose q and the error sizes so that a failure has a chance below 2<sup>−128</sup> or so.</p>

<h2 id="mlkem">ML-KEM and ML-DSA</h2>
<p>Plain LWE needs a big matrix A, of hundreds of kilobytes at real sizes. A can be made from a short seed instead of being sent, but the public keys still take about 10 to 20 kilobytes (FrodoKEM), and all of A has to be computed. The fix is structure. In <em>Ring-LWE</em> (Lyubashevsky, Peikert and Regev, 2010) the numbers are replaced by polynomials mod X<sup>256</sup> + 1 with coefficients mod q, so one polynomial does the work of a 256 × 256 block of A. <em>Module-LWE</em> uses a small matrix of such polynomials, 2 × 2 to 4 × 4, and changing its size changes the security level without changing the arithmetic. NTRU (Hoffstein, Pipher and Silverman, presented in 1996 and published in 1998) was the first practical scheme of this kind.</p>
<p><strong>ML-KEM</strong> (FIPS 203, August 2024; it is CRYSTALS-Kyber): q = 3329, polynomials of degree below 256, a k × k matrix with k = 2, 3 or 4 (ML-KEM-512, -768, -1024). The public key is t = A·s + e, and encryption is Regev’s idea with polynomials: u = Aᵀ·r + e₁ and v = tᵀ·r + e₂ + ⌈q/2⌉·m, where m is a 256-bit message. A transform due to Fujisaki and Okamoto turns this into a key agreement that is safe even when an attacker sends crafted ciphertexts: the receiver re-encrypts what it decrypted and rejects anything that does not match. ML-KEM-768 has a public key of 1184 bytes and a ciphertext of 1088 bytes.</p>
<p><strong>ML-DSA</strong> (FIPS 204, August 2024; it is CRYSTALS-Dilithium) is a Schnorr signature in lattice form. The public key is t = A·s₁ + s₂ with small s₁, s₂. To sign, pick a random y with small coefficients, compute w = A·y, take a challenge c from a hash of (the high bits of) w and the message, and answer z = y + c·s₁: <a href="puzzles-schnorr.html#schnorr">Schnorr’s s = k + e·x</a> with vectors of polynomials. One thing is new. z must not reveal s₁, and a z near the edge of its range would; so the signer throws such a z away and starts again with a new y. This is Lyubashevsky’s “Fiat–Shamir with aborts” (2009). ML-DSA-65 uses q = 8380417 and a 6 × 5 matrix; its public key is 1952 bytes and a signature 3309 bytes, against 57 and 114 for Ed448.</p>

<h2 id="why">Why it is believed secure</h2>
<ul>
<li><strong>Worst case to average case.</strong> Ajtai (1996) showed that some random lattice problems are as hard as approximate lattice problems in their hardest instances. Regev (2005) proved the same for LWE, using a quantum reduction: breaking random LWE would solve certain lattice problems in every lattice. Few cryptographic problems have that kind of guarantee, though the proofs do not cover the exact parameters used in practice.</li>
<li><strong>Decades of attacks.</strong> Lattice reduction has been studied since LLL in 1982 and was used for decades to break other cryptosystems (knapsacks, RSA with small exponents, biased signature nonces). The best attacks on LWE are still exponential in the dimension.</li>
<li><strong>No quantum shortcut is known.</strong> Shor’s algorithm finds hidden periods in abelian groups; no structure of that kind is known to help with lattices. Known quantum algorithms speed up parts of lattice attacks by modest factors only.</li>
<li><strong>A recent scare.</strong> In April 2024 a preprint by Yilei Chen claimed a polynomial-time quantum algorithm for LWE with certain parameters (which, even as claimed, did not include those of ML-KEM or ML-DSA). Within ten days a bug was found in the algorithm, and the author withdrew the main claim. It is a reminder that these problems are believed hard, not proven hard.</li>
</ul>

<h2 id="breaks">How it breaks</h2>
<ul>
<li><strong>Parameters too small.</strong> With a small dimension, or errors that are too small for q, lattice reduction finds the secret. The practice puzzles below are of this kind: n = 8 falls to plain search.</li>
<li><strong>Timing leaks.</strong> In KyberSlash (2024), several Kyber implementations divided a secret-dependent number by q with a processor division instruction whose time depends on the value; measuring the time recovered secret keys. Similar leaks through power use and electromagnetic signals have been shown on chips.</li>
<li><strong>Decryption failures.</strong> A ciphertext that fails to decrypt tells something about the secret. An attacker who can send many crafted ciphertexts and see which fail can learn the key; the Fujisaki–Okamoto transform and a negligible failure rate are the defence.</li>
<li><strong>Reused or predictable randomness.</strong> As with <a href="puzzles-schnorr.html#breaks">Schnorr nonces</a>, a repeated or guessable y in a signature, or r in encryption, can leak the secret or the message.</li>
<li><strong>Skipping the rejection step.</strong> A Dilithium-style signer that never restarts publishes z = y + c·s₁ values whose distribution leans toward s₁; enough of them reveal it.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Conservative parameters</strong> chosen from public estimates of lattice attacks (the “lattice estimator” of Albrecht and others), with margin for better attacks.</li>
<li><strong>Constant-time code:</strong> no secret-dependent branches, memory addresses or divisions. Implementations are tested with tools that look for such leaks.</li>
<li><strong>The FO transform in ML-KEM</strong> and deterministic or hedged randomness in ML-DSA (the signing randomness mixes the key, the message and fresh random bytes).</li>
<li><strong>Hybrids</strong> while the new schemes are young: TLS key agreement in major browsers combines ML-KEM with X25519, and PrimeChain’s pchy2_ addresses need both an ML-DSA-65 and an Ed448 signature. Breaking one is not enough.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>Toy sizes, small enough to break. Everything runs on this page; nothing is sent anywhere.</p>
<div class="ex"><h4>1. Recover an LWE secret</h4>
<p>q = 97, 2n equations b = A·s + e. The secret s has entries between −2 and 2; each error is −1, 0 or 1 (or 0 if you choose no errors). Find s.</p>
<p><label>Size <select id="la-lwe-n">{lwe_opts}</select></label> <label>Errors <select id="la-lwe-err"><option value="1" selected>−1, 0 or 1</option><option value="0">none</option></select></label> <button id="la-lwe-new" type="button">New puzzle</button></p>
<div id="la-lwe-puzzle" class="small"></div>
<p><label>s <input id="la-lwe-s" type="text" size="40" placeholder="e.g. 1, -2, 0, 2"></label> <button id="la-lwe-check" type="button">Check</button> <button id="la-lwe-solve" type="button">Solve it for me</button></p>
<p id="la-lwe-out" class="small" aria-live="polite"></p>
<details><summary>Hint: try every small s, in Python</summary><div id="la-lwe-py"></div></details>
<details><summary>Hint: Gaussian elimination, in PARI/GP</summary><p class="small">This solves the first n equations as if there were no errors, then prints the remainders of all 2n. With no errors it finds s; with errors, see what happens.</p><div id="la-lwe-gp"></div></details>
</div>
<div class="ex"><h4>2. Reduce a bad basis</h4>
<p>A lattice in two dimensions, given by a bad basis. Find a shortest nonzero vector in it (any one: −v is as short as v).</p>
<div id="la-2d-puzzle" class="small"></div>
<p><label>vector <input id="la-2d-v" type="text" size="30" placeholder="x, y"></label> <button id="la-2d-check" type="button">Check</button> <button id="la-2d-solve" type="button">Solve it for me</button> <button id="la-2d-new" type="button">New lattice</button></p>
<p id="la-2d-out" class="small" aria-live="polite"></p>
<details><summary>Hint: Gauss’s method, in Python</summary><div id="la-2d-py"></div></details>
<details><summary>Hint: in PARI/GP</summary><p class="small">qflll reduces a basis given as the columns of a matrix (in any dimension); qfminim finds the shortest vectors from the matrix of inner products.</p><div id="la-2d-gp"></div></details>
</div>
<div class="ex"><h4>3. Decrypt a letter</h4>
<p>Regev’s scheme with n = 8, q = 257 and a public key of 16 rows (errors −1, 0 or 1). A letter was encrypted bit by bit, its 8 bits from left to right. You have the secret key s. For each ciphertext (u, v), compute v − u·s mod q: near 0 means 0, near 128 means 1.</p>
<div id="la-rg-puzzle" class="small"></div>
<p><label>bits or letter <input id="la-rg-m" type="text" size="20" placeholder="e.g. 01000001 or A"></label> <button id="la-rg-check" type="button">Check</button> <button id="la-rg-new" type="button">New letter</button></p>
<p id="la-rg-out" class="small" aria-live="polite"></p>
<details><summary>The public key (A, b), for the curious</summary><div id="la-rg-pk" class="small"></div></details>
<details><summary>Hint: in Python</summary><div id="la-rg-py"></div></details>
</div>

<h2 id="onchain">On chain</h2>
<p>ML-DSA is in use on this chain: every pchy2_ address signs with ML-DSA-65 and Ed448 together, so forging a transaction means breaking both. There are no lattice puzzles with prizes on chain yet. The on-chain puzzles are discrete logarithms, <a href="puzzles.html#ladder">in numbers mod p</a> and <a href="puzzles-ec.html#onchain">on elliptic curves</a>. A large quantum computer would solve those; lattice schemes are meant to survive one.</p>

<h3>Sources</h3>
<ul>
<li>A. K. Lenstra, H. W. Lenstra Jr. and L. Lovász, “Factoring polynomials with rational coefficients”, Mathematische Annalen 261, 1982.</li>
<li>C. P. Schnorr and M. Euchner, “Lattice basis reduction: improved practical algorithms and solving subset sum problems”, Mathematical Programming 66, 1994.</li>
<li>M. Ajtai, “Generating hard instances of lattice problems”, STOC 1996.</li>
<li>J. Hoffstein, J. Pipher and J. Silverman, “NTRU: a ring-based public key cryptosystem”, ANTS III, 1998.</li>
<li>O. Regev, “On lattices, learning with errors, random linear codes, and cryptography”, STOC 2005; Journal of the ACM 56, 2009.</li>
<li>V. Lyubashevsky, “Fiat–Shamir with aborts: applications to lattice and factoring-based signatures”, ASIACRYPT 2009.</li>
<li>V. Lyubashevsky, C. Peikert and O. Regev, “On ideal lattices and learning with errors over rings”, EUROCRYPT 2010.</li>
<li>M. Albrecht, R. Player and S. Scott, “On the concrete hardness of Learning with Errors”, Journal of Mathematical Cryptology 9, 2015.</li>
<li>J. Bos, L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, J. Schanck, P. Schwabe, G. Seiler and D. Stehlé, “CRYSTALS-Kyber: a CCA-secure module-lattice-based KEM”, IEEE EuroS&amp;P 2018.</li>
<li>L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, P. Schwabe, G. Seiler and D. Stehlé, “CRYSTALS-Dilithium: a lattice-based digital signature scheme”, IACR Transactions on Cryptographic Hardware and Embedded Systems, 2018.</li>
<li>NIST, FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard, 2024. <a href="https://csrc.nist.gov/pubs/fips/203/final">csrc.nist.gov</a></li>
<li>NIST, FIPS 204: Module-Lattice-Based Digital Signature Standard, 2024. <a href="https://csrc.nist.gov/pubs/fips/204/final">csrc.nist.gov</a></li>
<li>D. J. Bernstein and others, “KyberSlash: exploiting secret-dependent division timings in Kyber implementations”, 2024.</li>
<li>Y. Chen, “Quantum algorithms for lattice problems”, IACR ePrint 2024/555 (the main claim was withdrawn after a bug was found).</li>
<li>P. Shor, “Algorithms for quantum computation: discrete logarithms and factoring”, FOCS 1994.</li>
</ul>
</div>

<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-lattice.js"></script>
'''

s = page("Lattices: ML-KEM and ML-DSA", "Lattice cryptography: short vectors, learning with errors, ML-KEM and ML-DSA, how they break, and practice puzzles in the browser.",
         sidebar("puzzles-lattice.html"), article)
open(SITE + "/puzzles-lattice.html", "w").write(s)
print("wrote", len(s), "bytes")
