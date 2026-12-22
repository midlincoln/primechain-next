#!/usr/bin/env python3
"""Builds site/puzzles-rsa.html: RSA and factoring, with practice in the browser."""
import os
import sys
from math import gcd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402

# The worked example (the classic one): p = 61, q = 53, e = 17.
p, q, e = 61, 53, 17
n, phi = p * q, (p - 1) * (q - 1)
d = pow(e, -1, phi)
assert (n, phi, d) == (3233, 3120, 2753) and gcd(e, phi) == 1 and e * d % phi == 1
m = 65
c = pow(m, e, n)
assert c == 2790 and pow(c, d, n) == m
# Try it: Bob encrypts 42; and a signature on 100.
t_c = pow(42, e, n)
assert pow(t_c, d, n) == 42
t_sig = pow(100, d, n)
assert pow(t_sig, e, n) == 100

SIZES = [40, 48, 56, 64, 96, 128, 160, 192]
opts = "".join(f'<option value="{b}"{" selected" if b == 48 else ""}>{b} bits</option>' for b in SIZES)

article = f'''<div class="article">
<h1>RSA and factoring</h1>
<p class="lead">Multiplying two primes is easy; splitting the product back into them is hard. RSA (1977) turns that into public-key encryption and signatures. It still protects much of the web, and it is the reason factoring records are news.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#keys">Keys</a> · <a href="#example">A worked example</a> · <a href="#why">Why it works</a> · <a href="#factoring">Factoring</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="keys">Keys</h2>
<ol>
<li>Pick two large primes p and q and multiply them: n = p·q.</li>
<li>Compute φ(n) = (p − 1)(q − 1), the number of values mod n that have an inverse.</li>
<li>Pick e with no common factor with φ(n); almost everyone uses e = 65537. Compute d = e<sup>−1</sup> mod φ(n).</li>
</ol>
<p>The public key is (n, e). The secret key is d, or equally p and q: whoever knows the factors computes d in a moment. To encrypt a number m below n, compute <strong>c = m<sup>e</sup> mod n</strong>; to decrypt, <strong>m = c<sup>d</sup> mod n</strong>. A signature on m is s = m<sup>d</sup> mod n, and anyone checks s<sup>e</sup> ≡ m.</p>

<h2 id="example">A worked example</h2>
<div class="ex"><h4>Worked example</h4>
<p>p = {p}, q = {q}, so n = <strong>{n}</strong> and φ(n) = 60 · 52 = {phi}. Take e = {e}. Then d = <strong>{d}</strong>, because 17 · 2753 = 46801 = 15 · 3120 + 1.</p>
<p>Bob encrypts m = {m}: c = 65<sup>17</sup> mod 3233 = <strong>{c}</strong>. Alice decrypts: 2790<sup>2753</sup> mod 3233 = 65.</p>
<p>The exponents are large but fast to compute by repeated squaring, as on <a href="puzzles.html#dlog">the discrete logarithm page</a>: 2753 needs about 12 squarings and a few multiplications.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>With the same key, what does Bob send for m = 42? And what is Alice’s signature on m = 100? (In PARI/GP: <code>Mod(42, 3233)^17</code>.)</p>
<details><summary>Answer</summary><p>c = 42<sup>17</sup> mod 3233 = {t_c}. The signature is 100<sup>2753</sup> mod 3233 = {t_sig}, and anyone can check {t_sig}<sup>17</sup> mod 3233 = 100.</p></details>
</div>

<h2 id="why">Why it works</h2>
<p>Euler’s theorem says m<sup>φ(n)</sup> ≡ 1 (mod n) for m with no common factor with n. Since e·d = 1 + k·φ(n), we get (m<sup>e</sup>)<sup>d</sup> = m · (m<sup>φ(n)</sup>)<sup>k</sup> ≡ m. (It holds for every m below n, by the Chinese remainder theorem.) For a prime modulus this is <a href="puzzles.html#setting">Fermat’s little theorem</a>.</p>
<p>Computing d needs φ(n), and φ(n) needs p and q: knowing φ(n) and n gives p and q at once, as the roots of x² − (n − φ(n) + 1)x + n. So, as far as anyone knows, breaking RSA means factoring n. That has never been proved; it is the bet.</p>

<h2 id="factoring">Factoring</h2>
<p>Proving that a number is prime is easy: the puzzle votes on this chain carry such proofs (Pratt certificates) and validators check them in a moment. Finding the factors of a product of two big primes is not. The methods, from the oldest:</p>
<ul>
<li><strong>Trial division:</strong> try every prime up to √n. Hopeless beyond about 20 digits.</li>
<li><strong>Fermat (1643):</strong> write n as a² − b² = (a − b)(a + b). Instant when p and q are close together.</li>
<li><strong>Pollard’s rho (1975):</strong> about √p steps to find a factor p. The browser uses it below.</li>
<li><strong>Pollard’s p − 1 (1974)</strong> and <strong>Lenstra’s elliptic curve method (1985):</strong> fast when p − 1, or the order of some curve mod p, has only small factors. ECM finds factors of up to about 80 digits.</li>
<li><strong>The quadratic sieve (Pomerance, 1981)</strong> and <strong>the number field sieve (1990s):</strong> combine many numbers with only small prime factors, as index calculus does for discrete logarithms. The number field sieve is the fastest known method for RSA keys.</li>
</ul>
<p>The record for an RSA-type number is RSA-250, 829 bits, factored in 2020 by Boudot, Gaudry, Guillevic, Heninger, Thomé and Zimmermann with about 2700 core-years of computing. Keys today are 2048 bits (about the strength of 112-bit symmetric keys) or 3072 bits (128-bit).</p>

<h2 id="breaks">How it breaks</h2>
<p>Real RSA keys are almost never broken by factoring a good n. They are broken by how they are made and used:</p>
<ul>
<li><strong>Shared primes:</strong> devices that start with too little randomness generate keys sharing a prime. One gcd of two moduli then factors both. In 2012 two teams (Heninger, Durumeric, Wustrow and Halderman; Lenstra and others) collected millions of public keys and factored tens of thousands this way, mostly in routers and other small devices.</li>
<li><strong>Primes close together:</strong> Fermat’s method. In 2022 Hanno Böck found printers whose keys fell to it in seconds.</li>
<li><strong>Structured primes:</strong> the ROCA flaw (2017) in an Infineon chip library made primes of a special form; about 750,000 Estonian ID cards had to be replaced.</li>
<li><strong>Textbook RSA:</strong> with e = 3 and a small m, m<sup>3</sup> is below n and the cube root gives m. RSA is also deterministic and multiplicative: the same m always gives the same c, and c·2<sup>e</sup> decrypts to 2m. Real systems always pad the message.</li>
<li><strong>Padding oracles:</strong> if a server reveals whether a decrypted message was padded correctly, a million or so queries decrypt any message (Bleichenbacher, 1998). The same flaw returned in many TLS servers in 2017 (ROBOT).</li>
<li><strong>A small d:</strong> if d is below about n<sup>1/4</sup>, continued fractions find it from (n, e) (Wiener, 1990).</li>
<li><strong>A quantum computer</strong> factors with Shor’s algorithm. Estimates for 2048-bit RSA fell from about 20 million noisy qubits for 8 hours (Gidney and Ekerå, 2019) to under a million qubits for under a week (Gidney, 2025).</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Padding:</strong> OAEP for encryption, PSS for signatures (PKCS #1 v2), never textbook RSA.</li>
<li><strong>Good randomness</strong> when keys are made, and a check of new moduli against known ones.</li>
<li><strong>Keys of 2048 bits or more,</strong> made by tested libraries.</li>
<li><strong>Moving away:</strong> elliptic curves give the same strength with much smaller keys, and post-quantum schemes (ML-KEM, ML-DSA) are replacing both. PrimeChain uses no RSA.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>Your browser makes the keys; nothing is sent anywhere, and there is no prize.</p>
<div class="ex"><h4>1. Break a small key</h4>
<p>A key with e = 65537 and a secret message c. Factor n, compute d, and read m.</p>
<p><label>Size of n <select id="rk-size">{opts}</select></label> <button id="rk-new" type="button">New key</button></p>
<div id="rk-puzzle" class="small"></div>
<p><label>m <input id="rk-m" type="text" inputmode="numeric" size="40" placeholder="the message"></label> <button id="rk-check" type="button">Check</button> <button id="rk-solve" type="button">Solve it for me</button></p>
<p id="rk-out" class="small" aria-live="polite"></p>
</div>
<p>The browser runs Pollard’s rho up to 64 bits. PARI/GP’s <code>factor</code> uses the methods above and splits 128 bits in a moment and 192 bits in seconds to minutes. Watch how the time grows; then remember that real keys are 2048 bits.</p>
<div class="ex"><h4>2. Two big keys, one shared prime</h4>
<p>Two 1024-bit keys from a device with a bad random number generator: they share one prime. No factoring method touches 1024 bits, but you do not need one. Find the shared prime.</p>
<div id="rg-puzzle" class="small"></div>
<p><label>Prime <input id="rg-p" type="text" inputmode="numeric" size="40"></label> <button id="rg-check" type="button">Check</button> <button id="rg-new" type="button">New keys</button></p>
<p id="rg-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><div id="rg-hint"></div></details>
</div>

<h2 id="onchain">On chain</h2>
<p>There are no factoring puzzles on the chain yet. For puzzles with prizes, see <a href="puzzles.html#ladder">the discrete logarithm puzzles</a> and <a href="puzzles-ec.html#onchain">the elliptic curve puzzles</a>.</p>

<h3>Sources</h3>
<ul>
<li>R. Rivest, A. Shamir and L. Adleman, “A method for obtaining digital signatures and public-key cryptosystems”, Communications of the ACM 21, 1978.</li>
<li>D. Boneh, “Twenty years of attacks on the RSA cryptosystem”, Notices of the AMS 46, 1999.</li>
<li>R. Crandall and C. Pomerance, <em>Prime Numbers: A Computational Perspective</em>, 2nd ed., Springer, 2005.</li>
<li>F. Boudot, P. Gaudry, A. Guillevic, N. Heninger, E. Thomé and P. Zimmermann, “Comparing the difficulty of factorization and discrete logarithm: a 240-digit experiment”, CRYPTO 2020; RSA-250 announced the same year.</li>
<li>N. Heninger, Z. Durumeric, E. Wustrow and J. A. Halderman, “Mining your Ps and Qs: detection of widespread weak keys in network devices”, USENIX Security 2012.</li>
<li>A. Lenstra, J. Hughes, M. Augier, J. Bos, T. Kleinjung and C. Wachter, “Ron was wrong, Whit is right”, 2012.</li>
<li>M. Nemec, M. Sys, P. Svenda, D. Klinec and V. Matyas, “The return of Coppersmith’s attack: practical factorization of widely used RSA moduli” (ROCA), ACM CCS 2017.</li>
<li>D. Bleichenbacher, “Chosen ciphertext attacks against protocols based on the RSA encryption standard PKCS #1”, CRYPTO 1998.</li>
<li>M. Wiener, “Cryptanalysis of short RSA secret exponents”, IEEE Transactions on Information Theory 36, 1990.</li>
<li>H. Böck, “Fermat factorization in the wild”, 2022. <a href="https://fermatattack.secvuln.info/">fermatattack.secvuln.info</a></li>
<li>C. Gidney and M. Ekerå, “How to factor 2048 bit RSA integers in 8 hours using 20 million noisy qubits”, Quantum 5, 2021 (arXiv 2019). C. Gidney, “How to factor 2048 bit RSA integers with less than a million noisy qubits”, 2025.</li>
</ul>
</div>

<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-rsa.js"></script>
'''

s = page("RSA and factoring", "RSA and factoring: how the keys work, how real keys were broken, and practice in the browser.",
         sidebar("puzzles-rsa.html"), article)
open(SITE + "/puzzles-rsa.html", "w").write(s)
print("wrote", len(s), "bytes")
