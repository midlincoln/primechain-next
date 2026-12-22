#!/usr/bin/env python3
"""Builds site/puzzles-pairing.html: pairings and BLS signatures, with practice in the browser."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402

# The curve y^2 = x^3 + x over F_p, p = 3 mod 4: supersingular, p + 1 points. F_p2 = F_p(i), i^2 = -1.
# The pairing is e(P, Q) = t(P, phi(Q)), phi(x, y) = (-x, i*y), t the reduced Tate pairing (Miller's
# algorithm). The same code was checked against PARI/GP's elltatepairing on random curves.


def f2mul(a, b, p):
    return ((a[0] * b[0] - a[1] * b[1]) % p, (a[0] * b[1] + a[1] * b[0]) % p)


def f2pow(a, e, p):
    r = (1, 0)
    while e:
        if e & 1:
            r = f2mul(r, a, p)
        a, e = f2mul(a, a, p), e >> 1
    return r


def add(P, Q, p):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
        return None
    s = (3 * P[0] * P[0] + 1) * pow(2 * P[1], -1, p) % p if P == Q else (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (s * s - P[0] - Q[0]) % p
    return (x, (s * (P[0] - x) - P[1]) % p)


def mul(k, P, p):
    R = None
    while k:
        if k & 1:
            R = add(R, P, p)
        P, k = add(P, P, p), k >> 1
    return R


def line(T, U, Q, p):  # at phi(Q); vertical lines are in F_p and vanish in the final power
    if T[0] == U[0] and (T[1] + U[1]) % p == 0:
        return (1, 0)
    s = (3 * T[0] * T[0] + 1) * pow(2 * T[1], -1, p) % p if T == U else (U[1] - T[1]) * pow(U[0] - T[0], -1, p) % p
    return ((-T[1] - s * (-Q[0] - T[0])) % p, Q[1] % p)


def miller(P, Q, r, p):
    """f_{r,P}(phi(Q)) with the steps, and the pairing."""
    f, T, steps = (1, 0), P, []
    for bit in bin(r)[3:]:
        f = f2mul(f2mul(f, f, p), line(T, T, Q, p), p)
        T = add(T, T, p)
        steps.append(("double", f, T))
        if bit == "1":
            f = f2mul(f, line(T, P, Q, p), p)
            T = add(T, P, p)
            steps.append(("add P", f, T))
    assert T is None
    return steps, f, f2pow(f, (p * p - 1) // r, p)


def pairing(P, Q, r, p):
    return miller(P, Q, r, p)[2]


def F(a):  # an element of F_p2
    return f"{a[0]} + {a[1]}i" if a[1] else f"{a[0]}"


def Pt(P):
    return "O" if P is None else f"({P[0]}, {P[1]})"


# The worked example: p = 43, 44 = 4·11 points, P = (4, 5) of order r = 11.
p, r, P = 43, 11, (4, 5)
assert (P[1] ** 2 - P[0] ** 3 - P[0]) % p == 0
assert 1 + sum(1 for x in range(p) for y in range(p) if (y * y - x ** 3 - x) % p == 0) == p + 1 == 44
assert mul(r, P, p) is None and mul(1, P, p) == P
steps, fP, g = miller(P, P, r, p)
assert g == (26, 20) and fP == (28, 3) and (p * p - 1) // r == 168
mults = [mul(k, P, p) for k in range(r)]
powers = [f2pow(g, k, p) for k in range(r)]
assert len(set(powers)) == r and f2pow(g, r, p) == (1, 0)
assert all(pairing(mults[a], mults[b], r, p) == powers[a * b % r] for a in range(1, r) for b in range(1, r))  # bilinear
assert mults[2] == (13, 24) and mults[3] == (14, 36) and pairing(mults[2], mults[3], r, p) == powers[6] == (11, 40)
assert all(powers[k] == (powers[r - k][0], (-powers[r - k][1]) % p) for k in range(1, r))  # g^-k is the conjugate
# Joux: a = 2, b = 3, c = 5; each computes e(other two)^own = g^30 = g^8.
ja, jb, jc = 2, 3, 5
joux = f2pow(pairing(mults[jb], mults[jc], r, p), ja, p)
assert joux == f2pow(pairing(mults[ja], mults[jc], r, p), jb, p) == f2pow(pairing(mults[ja], mults[jb], r, p), jc, p) == powers[8] == (7, 34)
# BLS: x = 4, pk = 4P; H(m) = (13, 19) (which is 9P, a fact nobody should know); sigma = 4·H.
bx, H = 4, (13, 19)
pk, sig = mul(bx, P, p), mul(bx, H, p)
assert pk == (23, 35) and mults[9] == H and sig == (14, 36) == mults[3]
assert pairing(sig, P, r, p) == pairing(H, pk, r, p) == powers[3] == (7, 9)
# Try it: e(7P, 2P), and which R has e(P, R) = g^4.
t_Q, t_R = mults[7], mults[4]
assert t_Q == (23, 8) and pairing(t_Q, mults[2], r, p) == powers[3] and pairing(P, t_R, r, p) == powers[4] == (2, 30)

table = ('<div style="overflow-x: auto"><table>\n<tr><td>k</td>' + "".join(f"<td>{k}</td>" for k in range(r)) +
         "</tr>\n<tr><td>kP</td>" + "".join(f"<td>{Pt(m)}</td>" for m in mults) +
         "</tr>\n<tr><td>g<sup>k</sup></td>" + "".join(f"<td>{F(x)}</td>" for x in powers) + "</tr>\n</table></div>")
miller_rows = "".join(f"<tr><td>{what}</td><td>{Pt(T) if T else 'O'}</td><td>{F(f)}</td></tr>" for what, f, T in steps)

# The BLS practice curve: r a 160-bit prime, p = 4·20·r − 1 (166 bits), G from SHA-256("G|0") times the cofactor.
CURVE = {
    "p": "58460065493236116728147393308651320786237301742959",
    "r": "730750818665451459101842416358141509827966271787",
    "gx": "39332085162848365643022277061057884320372903335191",
    "gy": "26608590317384033006450638816721969102745673421037",
}
cp, cr, CG = int(CURVE["p"]), int(CURVE["r"]), (int(CURVE["gx"]), int(CURVE["gy"]))
assert cp == 80 * cr - 1 and cp % 4 == 3 and (CG[1] ** 2 - CG[0] ** 3 - CG[0]) % cp == 0 and mul(cr, CG, cp) is None
assert all(pow(a, cr - 1, cr) == 1 and pow(a, cp - 1, cp) == 1 for a in (2, 3, 5, 7, 11, 13))  # PARI: isprime both

SIZES = [20, 24, 28, 32, 36]
opts = "".join(f'<option value="{b}"{" selected" if b == 28 else ""}>{b} bits</option>' for b in SIZES)

article = f'''<div class="article">
<h1>Pairings and BLS signatures</h1>
<p class="lead">On some elliptic curves there is a map that multiplies the secret exponents of two points together. It breaks some curves, and it builds things no other tool gives: three-party key agreement in one round, signatures that add up into one, encryption to an e-mail address. Ethereum’s validators sign with it.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#pairing">What a pairing is</a> · <a href="#example">A pairing by hand</a> · <a href="#mov">Moving a discrete log</a> · <a href="#joux">Three-party Diffie–Hellman</a> · <a href="#bls">BLS signatures</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="pairing">What a pairing is</h2>
<p>Take a curve with a point P of prime order r, as on <a href="puzzles-ec.html">the elliptic curves page</a>. A <em>pairing</em> is a map ê that takes two points and returns a number in a finite field, with one rule:</p>
<p style="text-align:center"><strong>ê(aP, bP) = ê(P, P)<sup>a·b</sup></strong></p>
<p>for all whole numbers a and b. The exponents of the two points are multiplied in the exponent of the result. This is called <em>bilinear</em>: ê(P + P′, Q) = ê(P, Q)·ê(P′, Q), and the same in the second place. The value g = ê(P, P) must not be 1, or the map says nothing.</p>
<p>Such maps come from 20th-century number theory: the Weil pairing (André Weil, 1940) and the Tate pairing (Tate, Lichtenbaum). Victor Miller showed in 1986 how to compute them fast, by an algorithm much like double-and-add. Two facts make them useful and dangerous:</p>
<ul>
<li>The result lives in the field F<sub>p<sup>k</sup></sub>, where k, the <em>embedding degree</em>, is the smallest number with r dividing p<sup>k</sup> − 1. For a random curve k is huge (about as large as r) and the pairing cannot even be written down. For some special curves k is small: 1, 2, 6 or 12.</li>
<li>For the result to be interesting on one point, ê(P, P) ≠ 1, one usually needs a second map φ on the curve (a <em>distortion map</em>) and pairs P with φ(P).</li>
</ul>
<p>The curves on this page are y² = x³ + x over F<sub>p</sub> with p ≡ 3 (mod 4). They have exactly p + 1 points (they are <em>supersingular</em>), embedding degree k = 2, and the distortion map φ(x, y) = (−x, i·y), where i is a square root of −1. The numbers a + b·i with a, b mod p form the field F<sub>p²</sub>, exactly as the complex numbers are built from the reals. The pairing used here is ê(P, Q) = t(P, φ(Q)), with t the (reduced) Tate pairing.</p>

<h2 id="example">A pairing by hand</h2>
<div class="ex"><h4>Worked example</h4>
<p>Take p = {p}. The curve y² = x³ + x mod 43 has 44 = 4·11 points. The point P = {Pt(P)} has prime order r = {r}. Its distorted image is φ(P) = (−4, 5i) = (39, 5i), a point of the same curve with coordinates in F<sub>43²</sub>.</p>
<p>Miller’s algorithm walks up to 11P = O by doubling and adding (11 is 1011 in binary), and at each step multiplies a running value f by the line it used, evaluated at φ(P):</p>
<div style="overflow-x: auto"><table>
<tr><th>Step</th><th>T</th><th>f</th></tr>
<tr><td>start</td><td>{Pt(P)}</td><td>1</td></tr>
{miller_rows}
</table></div>
<p>The last line, through 10P and P, is vertical; such lines have their value in F<sub>43</sub> and are dropped, because the final step kills them. That final step raises f to the power (p² − 1)/r = 1848/11 = {(p * p - 1) // r}: (28 + 3i)<sup>168</sup> = <strong>{F(g)}</strong>. This is g = ê(P, P). It satisfies g<sup>11</sup> = 1, as it must.</p>
<p>Here are the multiples of P and the powers of g side by side:</p>
{table}
<p>The pairing turns the second row into the third: ê(aP, bP) = g<sup>ab</sup>. For example 2P = {Pt(mults[2])} and 3P = {Pt(mults[3])}; the pairing of these two (Miller’s algorithm, then the power 168) is {F(powers[6])}, which is g<sup>6</sup>. (In the third row, g<sup>11−k</sup> is g<sup>k</sup> with the sign of i flipped: these numbers have “norm” a² + b² = 1, like points on a circle.)</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Use the table. (a) What is ê(Q, 2P) for Q = {Pt(t_Q)}? (b) Eve sees ê(P, R) = {F(powers[4])}. What is R?</p>
<details><summary>Answer</summary><p>(a) Q = 7P, so ê(7P, 2P) = g<sup>14</sup> = g<sup>3</sup> = {F(powers[3])}. (b) {F(powers[4])} is g<sup>4</sup>, so R = 4P = {Pt(t_R)}. Part (b) is the attack of the next section in miniature.</p></details>
</div>

<h2 id="mov">Moving a discrete log</h2>
<p>Suppose Eve wants k from Q = kP. She computes ê(P, P) = g and ê(P, Q) = g<sup>k</sup>, two numbers in F<sub>p<sup>k</sup></sub>, and now needs the discrete logarithm there, among <a href="puzzles.html#dlog">numbers mod p</a> instead of points. That is Menezes, Okamoto and Vanstone’s attack (MOV, 1993; Frey and Rück did the same with the Tate pairing in 1994). It helps Eve because finite fields have index calculus and the number field sieve, which are much faster than the √r of generic methods on a curve.</p>
<p>For a 256-bit supersingular curve, the problem moves to a 512-bit field F<sub>p²</sub>, where discrete logs are within reach of a large computation. So curves with small embedding degree are avoided for ordinary ECDH and ECDSA, and the elliptic curves page lists this among <a href="puzzles-ec.html#breaks">its ways to break</a>. For a random curve, k is so large that the attack does not apply.</p>

<h2 id="joux">Three-party Diffie–Hellman</h2>
<p>Diffie–Hellman lets two people agree on a secret by each sending one message. For three, it needs two rounds. Antoine Joux (2000) showed that a pairing does it in one: Alice, Bob and Carol pick secrets a, b, c and publish aP, bP, cP. Alice computes ê(bP, cP)<sup>a</sup>, Bob ê(aP, cP)<sup>b</sup>, Carol ê(aP, bP)<sup>c</sup>. All three get g<sup>abc</sup>.</p>
<div class="ex"><h4>Worked example</h4>
<p>With the table above: a = {ja}, b = {jb}, c = {jc}. Alice receives 3P = {Pt(mults[3])} and 5P = {Pt(mults[5])}, pairs them to get g<sup>15</sup> = g<sup>4</sup> = {F(powers[4])}, and squares it: <strong>{F(joux)}</strong>. Bob and Carol get the same number, g<sup>30</sup> = g<sup>8</sup>. Eve, who sees only the three points, can pair two of them, but that gives g<sup>ab</sup> or a similar power, not g<sup>abc</sup>.</p>
</div>
<p>Nobody knows how to do the same for four parties with pairings; that would need a “multilinear” map, and the proposed constructions have been broken or remain in doubt.</p>

<h2 id="bls">BLS signatures</h2>
<p>Boneh, Lynn and Shacham (2001) turned the pairing into a very short signature: a single point. Alice’s secret key is x, her public key pk = x·P. A hash function H turns any message into a point of the curve (with no known relation to P).</p>
<ul>
<li>To sign m: <strong>σ = x · H(m)</strong>, a single point.</li>
<li>To check: <strong>ê(σ, P) = ê(H(m), pk)</strong>. Both sides are ê(H(m), P)<sup>x</sup>.</li>
</ul>
<p>There is no nonce, so none can repeat or leak (compare <a href="puzzles-schnorr.html#breaks">Schnorr signatures</a>): signing is deterministic.</p>
<div class="ex"><h4>Worked example</h4>
<p>Alice’s secret is x = {bx}, so pk = 4P = {Pt(pk)}. Suppose her message hashes to H(m) = {Pt(H)}. She signs: σ = 4·H(m) = <strong>{Pt(sig)}</strong>. The checker computes ê(σ, P) = {F(pairing(sig, P, r, p))} and ê(H(m), pk) = {F(pairing(H, pk, r, p))}. They agree.</p>
<p>The checker never needed x, and never needed to know that H(m) is 9P. If anyone did know the multiple, they could sign alone: σ = 9·pk. So the hash to the curve must give points whose relation to P nobody knows.</p>
</div>
<p><strong>Aggregation</strong> is what makes BLS popular (Boneh, Gentry, Lynn and Shacham, 2003). Signatures on the same message by many keys add up: σ₁ + σ₂ + … is a valid signature for the key pk₁ + pk₂ + …, checked with two pairings however many signers there are. Signatures on different messages also add up, and the check needs one pairing per message. Ethereum’s consensus uses BLS signatures on the curve BLS12-381 for exactly this: the votes of its many validators are aggregated, so a block carries a few signatures instead of thousands.</p>
<p><strong>Identity-based encryption</strong> (Boneh and Franklin, 2001) is another use: anyone can encrypt to the public key “alice@example.com”, and a trusted authority gives Alice the matching secret key x·H(“alice@example.com”). It needs that authority, which could read every message.</p>

<h2 id="breaks">How it breaks</h2>
<ul>
<li><strong>The field is the weak side:</strong> the security of a pairing is the weaker of the discrete log on the curve (√r) and in F<sub>p<sup>k</sup></sub>. In 2016 Kim and Barbulescu improved the number field sieve for fields F<sub>p<sup>k</sup></sub> with k composite (the extended tower NFS). The popular curve BN254, believed to give 128-bit security, now gives roughly 100 bits; newer curves such as BLS12-381 were chosen with the larger fields this requires.</li>
<li><strong>The rogue-key attack:</strong> with aggregation, Mallory can announce the key pk<sub>M</sub> = y·P − pk<sub>A</sub> after seeing Alice’s. The sum pk<sub>A</sub> + pk<sub>M</sub> = y·P, so Mallory alone signs “for both”. The practice below does this.</li>
<li><strong>A bad hash to the curve:</strong> if H(m) = h·P with h computable (for example h = SHA-256(m)), anyone signs: σ = h·pk.</li>
<li><strong>Points outside the group:</strong> a verifier that does not check that σ and the keys lie in the group of order r can be fed points of small order, as with <a href="puzzles-ec.html#breaks">invalid points</a> on ordinary curves.</li>
<li><strong>A quantum computer</strong> computes discrete logs on the curve and in the field (Shor, 1994), so it breaks all pairing-based cryptography.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Pairing-friendly curves chosen for the newer estimates:</strong> Barreto–Naehrig (BN, 2005) and Barreto–Lynn–Scott (BLS12, 2002) curves with embedding degree 12, sized after 2016; BLS12-381 (Bowe, 2017) is the common choice, with r of 255 bits and p of 381 bits. These are ordinary curves with two different groups G₁ and G₂ instead of a distortion map, which is faster.</li>
<li><strong>Proof of possession:</strong> each key is registered with a signature proving its owner knows the secret, which a rogue key cannot have (Ristenpart and Yilek, 2007). Ethereum does this when a validator deposits. Another remedy multiplies each key by a hash of all keys before adding (Boneh, Drijvers and Neven, 2018).</li>
<li><strong>A standard hash to the curve</strong> (RFC 9380), which outputs points with no known relation to the generator.</li>
<li><strong>Subgroup checks</strong> on every received point.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>Both puzzles use curves y² = x³ + x with p ≡ 3 mod 4 and the pairing from the worked example, computed by the page with Miller’s algorithm. Nothing is sent anywhere, and there is no prize.</p>
<div class="ex"><h4>1. Move a curve discrete log into F<sub>p²</sub></h4>
<p>A fresh supersingular curve, a point P of prime order r, and Q = kP. Find k. Pair, and solve g<sup>k</sup> = h in F<sub>p²</sub>.</p>
<p><label>Size of r <select id="pa-size">{opts}</select></label> <button id="pa-new" type="button">New puzzle</button></p>
<div id="pa-puzzle" class="small"></div>
<p><label>k <input id="pa-k" type="text" inputmode="numeric" size="20" placeholder="your answer"></label> <button id="pa-check" type="button">Check</button> <button id="pa-solve" type="button">Solve it for me</button></p>
<p id="pa-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><div id="pa-hint"></div></details>
</div>
<p>At these sizes the field side is no easier than the curve side: the browser uses baby-step giant-step in F<sub>p²</sub>, about √r steps, as on the curve. The gain from MOV appears only at large sizes, where index calculus in the field beats √r. The browser solves up to 32 bits; at 36 bits use PARI/GP.</p>
<div class="ex"><h4>2. A rogue key</h4>
<p>Alice and Mallory sign jointly with the aggregate key pk<sub>A</sub> + pk<sub>M</sub>. Mallory announces pk<sub>M</sub> after seeing Alice’s key, and no proof of possession is asked. Give pk<sub>M</sub> and a signature σ on the message below that passes ê(σ, G) = ê(H(m), pk<sub>A</sub> + pk<sub>M</sub>), without Alice. Both points go in as “x, y”.</p>
<p class="small">The curve: p = <code class="num">{CURVE["p"]}</code> (166 bits), r = <code class="num">{CURVE["r"]}</code> (160 bits), G = (<code class="num">{CURVE["gx"]}</code>, <code class="num">{CURVE["gy"]}</code>). H(m) takes x = SHA-256(“m|0”) mod p, then “m|1” and so on until x³ + x is a square, and multiplies that point by the cofactor 80. This curve is a toy: its pairing lands in a 332-bit field, where MOV would find keys.</p>
<div id="pb-puzzle" class="small"></div>
<p><label>pk<sub>M</sub> <input id="pb-M" type="text" size="60" placeholder="x, y"></label></p>
<p><label>σ <input id="pb-S" type="text" size="60" placeholder="x, y"></label> <button id="pb-check" type="button">Check</button> <button id="pb-new" type="button">New key for Alice</button></p>
<p id="pb-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><div id="pb-hint"></div></details>
</div>

<h2 id="onchain">On chain</h2>
<p>PrimeChain Next uses no pairings: its hybrid addresses (pchy2_) sign with ML-DSA-65 together with Ed448, and its hashes are SHA3-256. There are no puzzles of this kind on chain yet. The puzzles with prizes are discrete logarithms: <a href="puzzles.html#ladder">in numbers mod p</a> and <a href="puzzles-ec.html#onchain">on elliptic curves</a>.</p>

<h3>Sources</h3>
<ul>
<li>V. Miller, “The Weil pairing, and its efficient calculation”, Journal of Cryptology 17, 2004 (notes from 1986).</li>
<li>A. Menezes, T. Okamoto and S. Vanstone, “Reducing elliptic curve logarithms to logarithms in a finite field”, IEEE Transactions on Information Theory 39, 1993.</li>
<li>G. Frey and H.-G. Rück, “A remark concerning m-divisibility and the discrete logarithm in the divisor class group of curves”, Mathematics of Computation 62, 1994.</li>
<li>A. Joux, “A one round protocol for tripartite Diffie–Hellman”, ANTS-IV, 2000 (Journal of Cryptology 17, 2004).</li>
<li>D. Boneh and M. Franklin, “Identity-based encryption from the Weil pairing”, CRYPTO 2001.</li>
<li>D. Boneh, B. Lynn and H. Shacham, “Short signatures from the Weil pairing”, ASIACRYPT 2001 (Journal of Cryptology 17, 2004).</li>
<li>D. Boneh, C. Gentry, B. Lynn and H. Shacham, “Aggregate and verifiably encrypted signatures from bilinear maps”, EUROCRYPT 2003.</li>
<li>T. Ristenpart and S. Yilek, “The power of proofs-of-possession: securing multiparty signatures against rogue-key attacks”, EUROCRYPT 2007.</li>
<li>D. Boneh, M. Drijvers and G. Neven, “Compact multi-signatures for smaller blockchains”, ASIACRYPT 2018.</li>
<li>P. Barreto and M. Naehrig, “Pairing-friendly elliptic curves of prime order”, SAC 2005.</li>
<li>S. Galbraith, K. Paterson and N. Smart, “Pairings for cryptographers”, Discrete Applied Mathematics 156, 2008.</li>
<li>T. Kim and R. Barbulescu, “Extended tower number field sieve: a new complexity for the medium prime case”, CRYPTO 2016.</li>
<li>R. Barbulescu and S. Duquesne, “Updating key size estimations for pairings”, Journal of Cryptology 32, 2019.</li>
<li>A. Faz-Hernández, S. Scott, N. Sullivan, R. Wahby and C. Wood, RFC 9380: Hashing to elliptic curves, 2023. <a href="https://www.rfc-editor.org/rfc/rfc9380">RFC 9380</a></li>
</ul>
</div>

<script>
var PAIRING_CURVE = {json.dumps(CURVE, separators=(",", ":"))};
</script>
<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-pairing.js"></script>
'''

s = page("Pairings and BLS signatures", "Pairings on elliptic curves: the MOV attack, three-party Diffie–Hellman, BLS signatures and their aggregation, with practice in the browser.",
         sidebar("puzzles-pairing.html"), article)
open(SITE + "/puzzles-pairing.html", "w").write(s)
print("wrote", len(s), "bytes")
