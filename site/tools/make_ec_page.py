#!/usr/bin/env python3
"""Builds site/puzzles-ec.html: elliptic curves (ECDH, ECDSA, EdDSA), with practice puzzles in the browser."""
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402

# The textbook curve y^2 = x^3 + 2x + 2 over F_17, G = (5, 1) of order 19 (checked with PARI/GP).
P17, A17 = 17, 2
G17 = (5, 1)


def add(P, Q, p=P17, a=A17):
    if P is None:
        return Q
    if Q is None:
        return P
    if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
        return None
    if P == Q:
        s = (3 * P[0] * P[0] + a) * pow(2 * P[1], -1, p) % p
    else:
        s = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
    x = (s * s - P[0] - Q[0]) % p
    return (x, (s * (P[0] - x) - P[1]) % p)


mult = [None]
for k in range(1, 20):
    mult.append(add(mult[-1], G17))
assert mult[19] is None and mult[2] == (6, 3) and mult[3] == (10, 6)


def pt(k):
    return "O" if mult[k % 19] is None else f"({mult[k % 19][0]}, {mult[k % 19][1]})"


table = ('<div style="overflow-x: auto"><table>\n<tr><td>k</td>' + "".join(f"<td>{k}</td>" for k in range(1, 20)) +
         "</tr>\n<tr><td>kG</td>" + "".join(f"<td>{pt(k)}</td>" for k in range(1, 20)) + "</tr>\n</table></div>")

# Practice curves y^2 = x^3 + ax + b over F_p, p = 3 mod 4, of prime order n, made with PARI/GP (ellcard).
PRACTICE = [
    {"bits": 20, "p": "821467", "a": "666747", "b": "785982", "n": "822049", "gx": "500952", "gy": "526246"},
    {"bits": 24, "p": "10137719", "a": "7937859", "b": "3475233", "n": "10138621", "gx": "8631991", "gy": "3991174"},
    {"bits": 28, "p": "157079971", "a": "123732937", "b": "62151821", "n": "157084111", "gx": "83444106", "gy": "9569290"},
    {"bits": 32, "p": "3733465763", "a": "2610598878", "b": "3226380437", "n": "3733546547", "gx": "537553009", "gy": "1147092629"},
    {"bits": 36, "p": "38729141863", "a": "18213921535", "b": "5069104271", "n": "38729287063", "gx": "11402802196", "gy": "33765559809"},
    {"bits": 40, "p": "1003268890579", "a": "132027111822", "b": "119610637333", "n": "1003269217499", "gx": "250492405091", "gy": "809532946750"},
]
for c in PRACTICE:  # every practice point must lie on its curve
    p, a, b, x, y = (int(c[k]) for k in ("p", "a", "b", "gx", "gy"))
    assert (y * y - (x * x * x + a * x + b)) % p == 0, c["bits"]

# The on-chain curve puzzles, known by the hash of their text (the puzzle IDs come from the votes).
DOCS = os.path.dirname(SITE) + "/docs/puzzles"
TEXTS = {}
for i, name in enumerate(["ec-01-48.txt", "ec-02-64.txt", "ec-03-80.txt", "ec-04-96.txt", "ec-05-256.txt"], 1):
    raw = open(DOCS + "/" + name, "rb").read()
    TEXTS[hashlib.sha3_256(raw).hexdigest()] = {"n": i, "text": raw.decode()}

opts = "".join(f'<option value="{i}"{" selected" if c["bits"] == 28 else ""}>{c["bits"]} bits</option>' for i, c in enumerate(PRACTICE))

article = f'''<div class="article">
<h1>Elliptic curves</h1>
<p class="lead">The same idea as <a href="puzzles.html#dlog">Diffie–Hellman</a>, in a different group: the points of a curve. Because no shortcut like index calculus is known for good curves, a 256-bit curve gives about the security of a 3072-bit prime field. Bitcoin, TLS, SSH and Signal all use them.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#points">Points on a curve</a> · <a href="#adding">Adding points</a> · <a href="#ecdh">ECDH</a> · <a href="#signatures">ECDSA and EdDSA</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On-chain puzzles</a></p></div>

<h2 id="points">Points on a curve</h2>
<p>Fix a prime p. An elliptic curve is the set of pairs (x, y) of numbers mod p with</p>
<p style="text-align:center"><strong>y² = x³ + a·x + b (mod p)</strong></p>
<p>for fixed a and b (with 4a³ + 27b² ≠ 0 mod p, so the curve has no sharp points), plus one extra point O, “the point at infinity”, which plays the role of zero. Take p = 17 and y² = x³ + 2x + 2. Trying every x from 0 to 16 finds 18 points, and with O there are 19.</p>
<p>Hasse proved in 1933 that the number of points is always close to p + 1: it differs by at most 2√p. Computing it exactly takes some work (Schoof’s algorithm, 1985), but it is fast in practice: PARI/GP’s <code>ellcard</code> counts the points of a 256-bit curve in seconds.</p>

<h2 id="adding">Adding points</h2>
<p>Points can be added. Over the real numbers the rule is geometric: draw the line through P and Q; it meets the curve in a third point; reflect it in the x-axis, and that is P + Q. For P + P use the tangent. Mod p the same formulas are used, with division meaning multiplication by an inverse mod p:</p>
<ul>
<li>slope s = (y<sub>Q</sub> − y<sub>P</sub>) / (x<sub>Q</sub> − x<sub>P</sub>), or for doubling s = (3x<sub>P</sub>² + a) / (2y<sub>P</sub>)</li>
<li>x<sub>R</sub> = s² − x<sub>P</sub> − x<sub>Q</sub>, &nbsp; y<sub>R</sub> = s·(x<sub>P</sub> − x<sub>R</sub>) − y<sub>P</sub></li>
<li>P + O = P, and a point plus its mirror image (x, −y) is O.</li>
</ul>
<div class="ex"><h4>Worked example</h4>
<p>On y² = x³ + 2x + 2 mod 17, take G = (5, 1). Doubling: s = (3·25 + 2) / 2 = 77/2. Mod 17, 77 is 9 and 1/2 is 9 (because 2·9 = 18 ≡ 1), so s = 81 ≡ 13. Then x = 13² − 10 = 159 ≡ 6 and y = 13·(5 − 6) − 1 = −14 ≡ 3. So <strong>2G = (6, 3)</strong>.</p>
<p>Adding again: G + 2G has slope (3 − 1)/(6 − 5) = 2, so x = 4 − 5 − 6 ≡ 10 and y = 2·(5 − 10) − 1 ≡ 6: <strong>3G = (10, 6)</strong>.</p>
</div>
<p>Repeating gives every multiple of G. After 19 steps it comes back to O, so G generates a group of 19 elements, a prime number:</p>
{table}
<p>Computing kG for a huge k is fast, by doubling and adding (about 2·log₂ k steps), exactly as g<sup>x</sup> mod p is computed by squaring and multiplying. Going back from kG to k is the <strong>elliptic curve discrete logarithm problem</strong> (ECDLP). Miller (1985) and Koblitz (1987) proposed it, independently, as the basis for cryptography.</p>

<h2 id="ecdh">Alice, Bob and Eve again: ECDH</h2>
<p>Alice and Bob agree in public on the curve and G = (5, 1).</p>
<ol>
<li>Alice picks a = 3 and sends A = 3G = <strong>(10, 6)</strong>.</li>
<li>Bob picks b = 10 and sends B = 10G = <strong>(7, 11)</strong>.</li>
<li>Alice computes 3·B = 30G, Bob computes 10·A = 30G. Since 30 = 19 + 11, both get 11G = <strong>(13, 10)</strong>.</li>
</ol>
<p>The shared secret is usually the x-coordinate, passed through a hash function to make a key. Eve sees G, A and B; to get the secret she needs a or b. As with numbers mod p, Mallory in the middle can still swap A and B, so real protocols sign them.</p>
<div class="ex"><h4>Try it</h4>
<p>Same curve and G. Alice’s secret is 5, Bob’s is 7. What do they send, and what is the secret?</p>
<details><summary>Answer</summary><p>A = 5G = {pt(5)}, B = 7G = {pt(7)}, secret 35G = 16G = {pt(16)}.</p></details>
</div>

<h2 id="signatures">Signatures: ECDSA and EdDSA</h2>
<p>A key pair is a secret number d and the public point Q = dG. To sign a message with hash z, <strong>ECDSA</strong> picks a fresh secret number k (the nonce), computes the point kG, takes r = its x-coordinate mod n (n is the order of G) and s = (z + r·d)/k mod n. The signature is (r, s); anyone with Q can check it. Bitcoin uses ECDSA (and since 2021 also Schnorr signatures) on the curve secp256k1.</p>
<p>The nonce must stay secret and must never repeat. Two signatures with the same k give two equations s₁k = z₁ + rd and s₂k = z₂ + rd, so k = (z₁ − z₂)/(s₁ − s₂) and then d follows: the whole secret key. This is how the signing key of the PlayStation 3 was recovered in 2010: Sony used the same k every time. Even a slightly biased nonce leaks the key over many signatures (lattice attacks).</p>
<p><strong>EdDSA</strong> (Ed25519, Bernstein and others, 2011) takes the nonce from a hash of the secret key and the message, so it cannot repeat by accident, and uses a curve (twisted Edwards form) whose formulas have no special cases. ECDSA can do the same with RFC 6979.</p>

<h2 id="breaks">How it breaks</h2>
<p>Let n be the order of G.</p>
<ul>
<li><strong>Generic methods:</strong> baby-step giant-step and Pollard’s rho take about √n steps, exactly as for numbers mod p. For a good curve nothing better is known: no index calculus, no number field sieve. That is why a 256-bit curve (√n ≈ 2<sup>128</sup>) is as strong as a 3072-bit prime field. The public record is a 112-bit curve, solved in 2009 with Pollard’s rho on about 200 PlayStation 3 consoles.</li>
<li><strong>Pohlig–Hellman:</strong> if n splits into small primes, the problem splits too. Curves in use have prime n, or a small cofactor (Curve25519 has 8 times a prime).</li>
<li><strong>Anomalous curves:</strong> if the number of points is exactly p, the problem can be moved to ordinary addition mod p and solved in moments (Smart; Satoh–Araki; Semaev; 1998–99). Such a curve looks fine and is worthless.</li>
<li><strong>Small embedding degree:</strong> for some curves, including supersingular ones, a pairing moves the problem into a finite field F<sub>p<sup>k</sup></sub> with small k, where index calculus works again (Menezes–Okamoto–Vanstone, 1993). Pairing-based cryptography uses such curves on purpose, with larger sizes.</li>
<li><strong>Invalid points:</strong> a device that does not check that a received point is on its curve can be fed a point of a weaker curve, and leak its secret piece by piece (Biehl, Meyer and Müller, 2000).</li>
<li><strong>A quantum computer</strong> running Shor’s algorithm breaks elliptic curves too, and estimates suggest with fewer qubits than RSA of similar strength (Roetteler and others, 2017).</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Standard, checked curves:</strong> P-256 (NIST), secp256k1 (Bitcoin), Curve25519 and Ed25519. The SafeCurves list by Bernstein and Lange sets out what to check.</li>
<li><strong>Nonces that cannot repeat:</strong> derived from the key and the message (EdDSA, RFC 6979).</li>
<li><strong>Point validation,</strong> or curves such as Curve25519 where every input is safe to use.</li>
<li><strong>Constant-time code,</strong> so the time a signature takes does not reveal the bits of the key.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>A practice puzzle on a small curve of prime order: find k with kG = P. Your browser makes the puzzle and can solve it with baby-step giant-step. Nothing is sent anywhere, and there is no prize: these are for practice.</p>
<div class="ex"><h4>Practice puzzle</h4>
<p><label>Size <select id="ec-size">{opts}</select></label> <button id="ec-new" type="button">New puzzle</button></p>
<div id="ec-puzzle" class="small"></div>
<p><label>k <input id="ec-k" type="text" inputmode="numeric" size="20" placeholder="your answer"></label> <button id="ec-check" type="button">Check</button> <button id="ec-solve" type="button">Solve it for me</button></p>
<p id="ec-out" class="small" aria-live="polite"></p>
</div>
<p>Baby-step giant-step stores about √n points, so the browser stops at 36 bits. With PARI/GP any size up to about 60 bits is quick to try (the page shows the commands with each puzzle). Watch how the time grows: four more bits double the work.</p>

<h2 id="onchain">On-chain puzzles</h2>
<p>Puzzles with prizes on testnet 5, opened by a validator vote and claimed with the wallet, as for <a href="puzzles.html#ladder">the discrete log puzzles</a>. The chain picked P from a block hash when each puzzle opened, so nobody knew k, and it checks a claim by computing kG. Only generic methods work on a good curve, so here each 16 bits mean 256 times the work. One of them is not a good curve.</p>
<p id="ec-live" class="small">Live data loads when the page opens (from /puzzles.json, about once a minute).</p>
<div id="ec-onchain"></div>
<div class="ex"><h4>Is k a solution?</h4>
<p><label>Puzzle <select id="eck-pz"></select></label></p>
<p><label>k <input id="eck-k" type="text" inputmode="numeric" size="40" placeholder="a whole number"></label> <button id="eck-go" type="button">Check</button></p>
<div id="eck-out" class="small" aria-live="polite"></div>
<p class="small">The page computes kG and compares it with P; nothing is sent. If k is correct and the puzzle is open, it shows the commands to claim the prize (<a href="wallet-linux.html">install the wallet</a> first).</p>
</div>

<h3>Sources</h3>
<ul>
<li>V. Miller, “Use of elliptic curves in cryptography”, CRYPTO 1985. N. Koblitz, “Elliptic curve cryptosystems”, Mathematics of Computation 48, 1987.</li>
<li>L. Washington, <em>Elliptic Curves: Number Theory and Cryptography</em>, 2nd ed., CRC Press, 2008.</li>
<li>D. Hankerson, A. Menezes and S. Vanstone, <em>Guide to Elliptic Curve Cryptography</em>, Springer, 2004.</li>
<li>N. Smart, “The discrete logarithm problem on elliptic curves of trace one”, Journal of Cryptology 12, 1999.</li>
<li>A. Menezes, T. Okamoto and S. Vanstone, “Reducing elliptic curve logarithms to logarithms in a finite field”, IEEE Transactions on Information Theory 39, 1993.</li>
<li>J. Bos, M. Kaihara, T. Kleinjung, A. Lenstra and P. Montgomery, “Solving a 112-bit prime elliptic curve discrete logarithm problem on game consoles using sloppy reduction”, International Journal of Applied Cryptography, 2012. <a href="https://infoscience.epfl.ch/record/164550">EPFL</a></li>
<li>D. Bernstein, N. Duif, T. Lange, P. Schwabe and B.-Y. Yang, “High-speed high-security signatures” (Ed25519), 2011. <a href="https://ed25519.cr.yp.to/">ed25519.cr.yp.to</a></li>
<li>D. Bernstein and T. Lange, SafeCurves. <a href="https://safecurves.cr.yp.to/">safecurves.cr.yp.to</a></li>
<li>T. Pornin, RFC 6979: deterministic ECDSA. <a href="https://www.rfc-editor.org/rfc/rfc6979">RFC 6979</a></li>
<li>M. Roetteler, M. Naehrig, K. Svore and K. Lauter, “Quantum resource estimates for computing elliptic curve discrete logarithms”, ASIACRYPT 2017. <a href="https://arxiv.org/abs/1706.06752">arXiv</a></li>
</ul>
</div>

<script>
var EC_PRACTICE = {json.dumps(PRACTICE, separators=(",", ":"))};
var EC_TEXTS = {json.dumps(TEXTS, separators=(",", ":")).replace("</", "<\\/")};
</script>
<script src="copy.js"></script>
<script src="puzzles-ec.js"></script>
'''

s = page("Elliptic curves", "Elliptic curve cryptography (ECDH, ECDSA, EdDSA): how it works, how it breaks, and practice puzzles in the browser.",
         sidebar("puzzles-ec.html"), article)
open(SITE + "/puzzles-ec.html", "w").write(s)
print("wrote", len(s), "bytes")
