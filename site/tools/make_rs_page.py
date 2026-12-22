#!/usr/bin/env python3
"""Builds site/puzzles-rs.html: Reed–Solomon codes and Shamir's secret sharing, with practice in the browser."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402

# Polynomials mod p as coefficient lists, lowest degree first.
P = 17


def ev(c, x, p=P):
    return sum(a * pow(x, i, p) for i, a in enumerate(c)) % p


def pmul(a, b, p=P):
    r = [0] * (len(a) + len(b) - 1)
    for i, u in enumerate(a):
        for j, v in enumerate(b):
            r[i + j] = (r[i + j] + u * v) % p
    return r


def lag(xs, i, at, p=P):  # the Lagrange basis value L_i(at) for the points xs
    num = den = 1
    for j, xj in enumerate(xs):
        if j != i:
            num, den = num * (at - xj), den * (xs[i] - xj)
    return num * pow(den, -1, p) % p


def interpolate(xs, ys, p=P):  # coefficients of the polynomial of degree < len(xs) through the points
    out = [0] * len(xs)
    for i in range(len(xs)):
        basis, den = [1], 1
        for j, xj in enumerate(xs):
            if j != i:
                basis, den = pmul(basis, [-xj % p, 1], p), den * (xs[i] - xj)
        c = ys[i] * pow(den, -1, p) % p
        out = [(o + c * b) % p for o, b in zip(out, basis)]
    return out


def solve(A, b, p=P):  # the unique solution of A·v = b mod p (A square, invertible)
    n = len(A)
    M = [row[:] + [bb] for row, bb in zip(A, b)]
    for c in range(n):
        r = next(r for r in range(c, n) if M[r][c] % p)
        M[c], M[r] = M[r], M[c]
        iv = pow(M[c][c], -1, p)
        M[c] = [v * iv % p for v in M[c]]
        for r in range(n):
            if r != c and M[r][c]:
                f = M[r][c]
                M[r] = [(v - f * w) % p for v, w in zip(M[r], M[c])]
    return [M[r][n] for r in range(n)]


def poly(c, var="x"):  # 5 + 2x + 7x²
    sup = {2: "²", 3: "³"}
    terms = []
    for i, a in enumerate(c):
        if a == 0:
            continue
        mon = "" if i == 0 else var + sup.get(i, "")
        terms.append((str(a) if a != 1 or i == 0 else "") + mon)
    return " + ".join(terms) if terms else "0"


def co(c):  # a coefficient in front of a variable: 1 is left out
    return "" if c == 1 else str(c)


# The worked example: F_17, k = 3, n = 5, message (5, 2, 7), so f(x) = 5 + 2x + 7x².
msg = [5, 2, 7]
XS = [1, 2, 3, 4, 5]
cw = [ev(msg, x) for x in XS]
assert cw == [14, 3, 6, 6, 3]
assert (5 + 2 * 2 + 7 * 4) == 37 and 37 % 17 == 3

# Erasures: f(2) and f(5) lost; recover from x = 1, 3, 4.
kx, ky = [1, 3, 4], [14, 6, 6]
L2 = [lag(kx, i, 2) for i in range(3)]
assert L2 == [6, 1, 11] and pow(6, -1, P) == 3 and pow(3, -1, P) == 6
assert sum(y * l for y, l in zip(ky, L2)) == 156 and 156 % P == 3 == cw[1]
assert interpolate(kx, ky) == msg and ev(interpolate(kx, ky), 5) == cw[4]

# Errors (Berlekamp–Welch, t = 1): the value at x = 4 arrives as 10 instead of 6.
recv = cw[:]
recv[3] = 10
# Unknowns q0..q3 and e0, with E(x) = x + e0: q0 + q1·x + q2·x² + q3·x³ − y·e0 = y·x.
A = [[1, x, x * x % P, x ** 3 % P, -y % P] for x, y in zip(XS, recv)]
b = [y * x % P for x, y in zip(XS, recv)]
sol = solve(A, b)
Qc, e0 = sol[:4], sol[4]
assert e0 == 13 and Qc == pmul(msg, [13, 1]) and Qc == [14, 14, 8, 7]
assert all(ev(Qc, x) == y * (x + e0) % P for x, y in zip(XS, recv))
assert ev(Qc, 1) == 9 and 14 + 14 + 8 + 7 == 43 and 14 * (1 + 13) == 196 and 196 % P == 9  # the check shown for x = 1

# Try it (erasures): message (3, 1, 4); known f(2), f(4), f(5); find f(1) and f(3).
t_msg = [3, 1, 4]
t_cw = [ev(t_msg, x) for x in XS]
assert interpolate([2, 4, 5], [t_cw[1], t_cw[3], t_cw[4]]) == t_msg

# Shamir: shares at x = 1, 2, 3 give f(0) = 3·y1 − 3·y2 + y3 (mod 17).
assert [lag([1, 2, 3], i, 0) for i in range(3)] == [3, P - 3, 1]
sh_poly = [11, 6, 9]
sh = [ev(sh_poly, x) for x in (1, 2, 3)]
assert sh == [9, 8, 8] and (3 * sh[0] - 3 * sh[1] + sh[2]) % P == 11
# Every secret fits two shares: for each s there is one parabola through (0, s), (1, 9), (2, 8).
assert all(interpolate([0, 1, 2], [s, 9, 8])[0] == s for s in range(P))

article = f'''<div class="article">
<h1>Reed–Solomon codes</h1>
<p class="lead">Write a message as a polynomial, send its values at more points than needed, and any large enough set of them gives the message back, even if some values are lost or wrong. Reed and Solomon described this in 1960. It protects CDs, QR codes and pictures from space probes, and the same mathematics splits secrets (Shamir, 1979) and underlies STARK proofs.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#idea">The idea</a> · <a href="#encode">Encoding</a> · <a href="#erasures">Lost values</a> · <a href="#errors">Wrong values</a> · <a href="#limits">How many, at most</a> · <a href="#shamir">Shamir’s secret sharing</a> · <a href="#uses">Where it is used</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="idea">The idea</h2>
<p>Two points fix a line; three points fix a parabola. In general, k values fix a polynomial of degree less than k: there is exactly one through them. So if a message is k numbers, use them as the coefficients of a polynomial f, and send f at n points, with n larger than k. Any k of the n values give f back, and with it the message. The extra n − k values are the protection.</p>
<p>The arithmetic is done mod a prime p (in a finite field), so every value is a number from 0 to p − 1 and fits in a fixed space, and division always works (except by 0). Real systems usually use the field of 256 elements, where each value is a byte; this page uses numbers mod a prime, where the arithmetic is plain. The n points must be different numbers mod p, so n is at most p.</p>

<h2 id="encode">Encoding</h2>
<div class="ex"><h4>Worked example</h4>
<p>Work mod p = {P}, with k = 3 and n = 5. The message ({msg[0]}, {msg[1]}, {msg[2]}) becomes f(x) = <strong>{poly(msg)}</strong>. Its values at x = 1, 2, 3, 4, 5 are</p>
<p style="text-align:center"><strong>({", ".join(map(str, cw))})</strong></p>
<p>For example f(2) = 5 + 4 + 28 = 37 = 2·17 + 3, so f(2) = 3. These five numbers are the <em>codeword</em>.</p>
</div>

<h2 id="erasures">Lost values (erasures)</h2>
<p>Suppose some values never arrive, and the receiver knows which. Any k of the others are enough. Lagrange’s formula gives the polynomial through k points directly: for the known points x₁, …, x<sub>k</sub> with values y₁, …, y<sub>k</sub>,</p>
<p style="text-align:center"><strong>f(x) = y₁·L₁(x) + … + y<sub>k</sub>·L<sub>k</sub>(x),</strong> &nbsp; where L<sub>i</sub>(x) = ∏<sub>j≠i</sub> (x − x<sub>j</sub>)/(x<sub>i</sub> − x<sub>j</sub>).</p>
<p>Each L<sub>i</sub> is 1 at x<sub>i</sub> and 0 at the other known points, so the sum takes the right value at each of them.</p>
<div class="ex"><h4>Worked example</h4>
<p>Of the codeword above only f(1) = 14, f(3) = 6 and f(4) = 6 arrive. To get the lost f(2):</p>
<p>L₁(2) = (2−3)(2−4) / ((1−3)(1−4)) = 2/6 = 1/3. Mod 17, 1/3 is 6 (3·6 = 18 ≡ 1), so L₁(2) = {L2[0]}.<br>
L₃(2) = (2−1)(2−4) / ((3−1)(3−4)) = (−2)/(−2) = {L2[1]}.<br>
L₄(2) = (2−1)(2−3) / ((4−1)(4−3)) = −1/3 ≡ −6 ≡ {L2[2]}.</p>
<p>f(2) = 14·6 + 6·1 + 6·11 = 156 = 9·17 + 3, so <strong>f(2) = 3</strong>, as sent. Keeping x as a variable instead gives the whole polynomial back, {poly(interpolate(kx, ky))}: the message.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Another message, same p, k and points. Only f(2) = {t_cw[1]}, f(4) = {t_cw[3]} and f(5) = {t_cw[4]} arrive. What are f(1) and f(3), and what was the message?</p>
<details><summary>Answer</summary><p>The message is ({t_msg[0]}, {t_msg[1]}, {t_msg[2]}), so f(x) = {poly(t_msg)}, f(1) = {t_cw[0]} and f(3) = {t_cw[2]}. In PARI/GP: <code>polinterpolate([2, 4, 5], Mod([{t_cw[1]}, {t_cw[3]}, {t_cw[4]}], 17))</code></p></details>
</div>

<h2 id="errors">Wrong values (errors)</h2>
<p>Harder: some values arrive changed, and the receiver does not know which. Trying every set of k values and keeping the polynomial that agrees with most of the others works, but the number of sets grows very fast. Berlekamp and Welch (patented 1986) found a way with plain linear algebra.</p>
<p>Suppose at most t values are wrong. Let E(x) be the polynomial with roots at the wrong points, E(x) = (x − a₁)…(x − a<sub>t</sub>): the <em>error locator</em>. Nobody knows it yet. At every point x<sub>i</sub> with received value y<sub>i</sub>,</p>
<p style="text-align:center"><strong>f(x<sub>i</sub>)·E(x<sub>i</sub>) = y<sub>i</sub>·E(x<sub>i</sub>),</strong></p>
<p>because either y<sub>i</sub> is right, or E(x<sub>i</sub>) = 0. Call Q = f·E, a polynomial of degree less than k + t. Then Q(x<sub>i</sub>) = y<sub>i</sub>·E(x<sub>i</sub>) for all n points, and this is a set of n linear equations in the k + t coefficients of Q and the t unknown coefficients of E. When n ≥ k + 2t, solve them, and divide: <strong>f = Q / E</strong>. The roots of E show where the errors were.</p>
<div class="ex"><h4>Worked example</h4>
<p>The codeword ({", ".join(map(str, cw))}) arrives as ({", ".join(map(str, recv))}): the value at x = 4 changed. Here n = 5, k = 3, so t = 1 error can be corrected. Write E(x) = x + e₀ and Q(x) = q₀ + q₁x + q₂x² + q₃x³. The five equations Q(x<sub>i</sub>) = y<sub>i</sub>·(x<sub>i</sub> + e₀) are, for x = 1, …, 5,</p>
<p class="small">{"<br>".join(f"q₀ + {co(x)}q₁ + {co(x * x % P)}q₂ + {co(x ** 3 % P)}q₃ = {y}·({x} + e₀)" for x, y in zip(XS, recv))}</p>
<p class="small">(powers of x are reduced mod 17). They have exactly one solution: e₀ = {e0} and Q(x) = {poly(Qc)}. So E(x) = x + 13 = x − 4: the error is at <strong>x = 4</strong>. Check at x = 1: Q(1) = 14 + 14 + 8 + 7 = 43 ≡ 9, and 14·(1 + 13) = 196 ≡ 9.</p>
<p>Dividing, Q(x) / (x − 4) = <strong>{poly(msg)}</strong>, the message, and f(4) = 6 is the right value.</p>
</div>
<p>Berlekamp–Welch takes about n³ steps. Decoders in hardware use faster methods built on Berlekamp’s algorithm (1968) and Massey’s version of it (1969), which take about n² steps; the result is the same.</p>

<h2 id="limits">How many, at most</h2>
<p>Two different polynomials of degree less than k can agree at most at k − 1 points (their difference has at most k − 1 roots). So two codewords differ in at least <strong>d = n − k + 1</strong> places, the <em>minimum distance</em> of the code. That gives the limits:</p>
<ul>
<li>up to <strong>n − k erasures</strong> (any k values are left);</li>
<li>up to <strong>(n − k)/2 errors</strong>, rounded down (a received word is then nearer to the sent codeword than to any other);</li>
<li>or a mix: e errors and s erasures as long as 2e + s ≤ n − k.</li>
</ul>
<p>No code can do better. The Singleton bound (1964) says that any code that sends k symbols as n has distance at most n − k + 1. Codes that reach it are called <em>maximum distance separable</em> (MDS); Reed–Solomon codes are the standard example. The price is that the alphabet must be at least as large as n: here, n ≤ p.</p>
<p>With more errors than (n − k)/2, the decoder may fail, or worse, find a different codeword and return a wrong message without noticing. Guruswami and Sudan (1999) showed how to go further and list every codeword within about n − √(nk) errors; there may then be more than one.</p>

<h2 id="shamir">Shamir’s secret sharing</h2>
<p>The same mathematics, read the other way. To split a secret s among n people so that any k of them can recover it, but fewer learn nothing (Shamir, 1979):</p>
<ol>
<li>pick a polynomial f of degree less than k with f(0) = s and the other k − 1 coefficients random;</li>
<li>give person i the share (i, f(i)).</li>
</ol>
<p>Any k shares give f by Lagrange’s formula, and s = f(0). With k − 1 shares, every secret is equally possible: for each candidate s there is exactly one polynomial through (0, s) and the k − 1 shares. The shares are the codeword of a Reed–Solomon code, and recovering the secret is decoding erasures.</p>
<div class="ex"><h4>Try it</h4>
<p>Mod 17, k = 3. The shares are (1, {sh[0]}), (2, {sh[1]}), (3, {sh[2]}). Lagrange’s formula at x = 0 for the points 1, 2, 3 works out to s = 3·y₁ − 3·y₂ + y₃. What is the secret? And why can the holders of the first two shares learn nothing?</p>
<details><summary>Answer</summary><p>s = 3·9 − 3·8 + 8 = 11 (the polynomial was {poly(sh_poly)}). With only (1, 9) and (2, 8), for every s from 0 to 16 there is exactly one parabola through (0, s), (1, 9) and (2, 8), so all 17 secrets fit equally well.</p></details>
</div>

<h2 id="uses">Where it is used</h2>
<ul>
<li><strong>CDs and DVDs:</strong> two Reed–Solomon codes with the data interleaved between them (CIRC), so a scratch that wipes out a long run of bits becomes a few erasures in many codewords.</li>
<li><strong>QR codes:</strong> four levels, which can restore about 7%, 15%, 25% or 30% of the code. The PDF417 barcode on many boarding passes and ID cards uses Reed–Solomon over numbers mod 929.</li>
<li><strong>Space:</strong> the Voyager probes sent their pictures from Uranus and Neptune with a Reed–Solomon code wrapped around a convolutional code; the (255, 223) code became a standard for space links.</li>
<li><strong>Storage:</strong> RAID 6 keeps two extra disks’ worth of Reed–Solomon-style parity, so any two disks may fail. Large cloud stores split each file into k pieces plus extras the same way.</li>
<li><strong>Proofs:</strong> STARKs check that a computation was done correctly by testing that some data is close to a Reed–Solomon codeword (a polynomial of low degree), with the FRI protocol, and commit to it with hashes. See <a href="puzzles-zk.html">zero knowledge</a>.</li>
</ul>

<h2 id="breaks">How it breaks</h2>
<p>A code is not a cipher: anyone can decode it. What can go wrong is that the decoding is wrong, or that the secret in secret sharing leaks.</p>
<ul>
<li><strong>Too many errors:</strong> beyond (n − k)/2 errors the decoder may return a different, valid-looking message. A long burst of errors in one codeword does exactly that, which is why real systems interleave.</li>
<li><strong>Cheating shareholders:</strong> in Shamir’s scheme a person who hands in a false share changes the recovered secret, and the others cannot tell from k shares alone. With more than k shares, the false ones are errors, and Berlekamp–Welch finds them.</li>
<li><strong>Bad randomness in secret sharing:</strong> if the other coefficients are not random (for example, derived from the secret), fewer than k shares may reveal it.</li>
<li><strong>Codes as public keys:</strong> because Reed–Solomon codes have so much structure, encryption schemes that tried to hide them were broken (Sidelnikov and Shestakov, 1992). See <a href="puzzles-mceliece.html">McEliece</a>.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Interleaving and two layers:</strong> CDs and deep-space links spread each codeword out and combine two codes, so bursts become scattered errors that each code can handle.</li>
<li><strong>A checksum on top</strong> (such as a CRC), so a wrong decoding is noticed instead of used.</li>
<li><strong>Verifiable secret sharing</strong> (Feldman, 1987): the dealer publishes commitments to the coefficients, so each share can be checked when it is handed in.</li>
<li><strong>Hashes in proofs:</strong> STARKs commit to the codeword with a Merkle tree of hashes and check random positions, so a prover cannot change values after the fact.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>Three puzzles your browser makes and checks; it can also solve them, and the hints give PARI/GP commands. The first two work mod 929, like PDF417; the message is four numbers (m₀, m₁, m₂, m₃), the coefficients of f(x) = m₀ + m₁x + m₂x² + m₃x³. Nothing is sent anywhere.</p>
<div class="ex"><h4>1. Lost values</h4>
<p>The codeword is f(1), …, f(10); six values were lost. Find the message.</p>
<div id="rs-er-puzzle" class="small"></div>
<p><label>Message <input id="rs-er-m" type="text" size="30" placeholder="m₀, m₁, m₂, m₃"></label> <button id="rs-er-check" type="button">Check</button> <button id="rs-er-solve" type="button">Solve it for me</button> <button id="rs-er-new" type="button">New puzzle</button></p>
<p id="rs-er-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><div id="rs-er-hint"></div></details>
</div>
<div class="ex"><h4>2. Wrong values</h4>
<p>The codeword is f(1), …, f(12), so up to (12 − 4)/2 = 4 errors can be corrected. Four values were changed. Find the message (and, if you like, which values were wrong).</p>
<div id="rs-bw-puzzle" class="small"></div>
<p><label>Message <input id="rs-bw-m" type="text" size="30" placeholder="m₀, m₁, m₂, m₃"></label> <button id="rs-bw-check" type="button">Check</button> <button id="rs-bw-solve" type="button">Solve it for me</button> <button id="rs-bw-new" type="button">New puzzle</button></p>
<p id="rs-bw-out" class="small" aria-live="polite"></p>
<details><summary>Hint: Berlekamp–Welch in PARI/GP</summary><p class="small">The matrix has one row per point: the powers of x for Q, then −y times the powers of x for E. Any nonzero solution gives f = Q/E.</p><div id="rs-bw-hint"></div></details>
</div>
<div class="ex"><h4>3. Shamir’s secret sharing</h4>
<p>A secret was split mod the prime p = 2<sup>127</sup> − 1 with k = 3: any three of five shares recover it. Here are three. Find the secret f(0).</p>
<div id="rs-sh-puzzle" class="small"></div>
<p><label>Secret <input id="rs-sh-s" type="text" inputmode="numeric" size="42" placeholder="f(0)"></label> <button id="rs-sh-check" type="button">Check</button> <button id="rs-sh-solve" type="button">Solve it for me</button> <button id="rs-sh-new" type="button">New puzzle</button></p>
<p id="rs-sh-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><div id="rs-sh-hint"></div></details>
</div>

<h2 id="onchain">On chain</h2>
<p>There are no Reed–Solomon puzzles on chain yet. The on-chain puzzles with prizes are discrete logarithms: <a href="puzzles.html#ladder">in numbers mod p</a> and <a href="puzzles-ec.html#onchain">on elliptic curves</a>. PrimeChain Next itself uses no error-correcting codes today. Its planned private cash is designed around a STARK note pool (not built yet), and STARKs rest on Reed–Solomon codes and hashes.</p>

<h3>Sources</h3>
<ul>
<li>I. S. Reed and G. Solomon, “Polynomial codes over certain finite fields”, Journal of the Society for Industrial and Applied Mathematics 8, 1960.</li>
<li>R. C. Singleton, “Maximum distance q-nary codes”, IEEE Transactions on Information Theory 10, 1964.</li>
<li>E. R. Berlekamp, <em>Algebraic Coding Theory</em>, McGraw-Hill, 1968.</li>
<li>J. L. Massey, “Shift-register synthesis and BCH decoding”, IEEE Transactions on Information Theory 15, 1969.</li>
<li>L. R. Welch and E. R. Berlekamp, “Error correction for algebraic block codes”, US Patent 4,633,470, 1986.</li>
<li>A. Shamir, “How to share a secret”, Communications of the ACM 22, 1979.</li>
<li>P. Feldman, “A practical scheme for non-interactive verifiable secret sharing”, FOCS 1987.</li>
<li>V. Guruswami and M. Sudan, “Improved decoding of Reed–Solomon and algebraic-geometry codes”, IEEE Transactions on Information Theory 45, 1999.</li>
<li>F. J. MacWilliams and N. J. A. Sloane, <em>The Theory of Error-Correcting Codes</em>, North-Holland, 1977.</li>
<li>E. Ben-Sasson, I. Bentov, Y. Horesh and M. Riabzev, “Fast Reed–Solomon interactive oracle proofs of proximity” (FRI), ICALP 2018.</li>
</ul>
</div>

<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-rs.js"></script>
'''

s = page("Reed–Solomon codes", "Reed–Solomon codes: correcting lost and wrong values with polynomials, Shamir's secret sharing, and practice in the browser.",
         sidebar("puzzles-rs.html"), article)
open(SITE + "/puzzles-rs.html", "w").write(s)
print("wrote", len(s), "bytes")
