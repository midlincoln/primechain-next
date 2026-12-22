#!/usr/bin/env python3
"""Builds site/puzzles-schnorr.html: ElGamal and Schnorr signatures, with practice in the browser."""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402

# The worked example: p = 23, g = 2 of prime order q = 11, Alice's secret x = 7.
p, q, g, x = 23, 11, 2, 7
assert pow(g, q, p) == 1 and g != 1
h = pow(g, x, p)
assert h == 13

# ElGamal: Bob sends m = 5 with r = 4.
m, r = 5, 4
c1, c2 = pow(g, r, p), m * pow(h, r, p) % p
assert (c1, c2) == (16, 21) and pow(h, r, p) == 18 and pow(c1, x, p) == 18
assert c2 * pow(pow(c1, x, p), -1, p) % p == m and pow(18, -1, p) == 9
# Try it: decrypt (c1, c2) made with m = 10, r = 6.
t_c1, t_c2 = pow(g, 6, p), 10 * pow(h, 6, p) % p
t_s = pow(t_c1, x, p)
assert t_c2 * pow(t_s, -1, p) % p == 10

# Schnorr: k = 3, e = 5 (a stand-in for the hash).
k, e = 3, 5
R, s = pow(g, k, p), (k + e * x) % q
assert (R, s) == (8, 5) and pow(g, s, p) == R * pow(h, e, p) % p == 9 and pow(h, e, p) == 4
# Try it: sign with k = 5, e = 3.
t_R, t_sig = pow(g, 5, p), (5 + 3 * x) % q
assert pow(g, t_sig, p) == t_R * pow(h, 3, p) % p

# The practice group: a safe prime p = 2q + 1 of 256 bits, g = 4 of order q (made and checked with PARI/GP).
GROUP = {
    "p": "126722202826238089593165648871202450795692834479359372674058881431348434973047",
    "q": "63361101413119044796582824435601225397846417239679686337029440715674217486523",
    "g": "4",
}
assert int(GROUP["p"]) == 2 * int(GROUP["q"]) + 1 and pow(4, int(GROUP["q"]), int(GROUP["p"])) == 1

article = f'''<div class="article">
<h1>ElGamal and Schnorr signatures</h1>
<p class="lead">The group of <a href="puzzles.html#dlog">Diffie–Hellman</a> can do more than agree on a key: it can encrypt (ElGamal, 1985) and sign (Schnorr, 1989). Schnorr’s signature on a curve is EdDSA: PrimeChain’s hybrid addresses (pchy2_) sign with Ed448 together with ML-DSA, and Bitcoin has used Schnorr signatures since 2021.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#setting">The setting</a> · <a href="#elgamal">ElGamal encryption</a> · <a href="#schnorr">Schnorr signatures</a> · <a href="#why">Why it is secure</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="setting">The setting</h2>
<p>A prime p, and a number g whose powers mod p repeat after a prime number q of steps (g<sup>q</sup> ≡ 1). Alice’s secret key is a number x below q; her public key is h = g<sup>x</sup> mod p. Finding x from h is the <a href="puzzles.html#dlog">discrete logarithm</a>.</p>
<p>The example on this page: p = {p}, g = {g}, which has order q = {q} (2<sup>11</sup> = 2048 = 89·23 + 1), Alice’s secret x = {x}, so her public key is h = 2<sup>7</sup> = 128 ≡ <strong>{h}</strong> (mod 23).</p>

<h2 id="elgamal">ElGamal encryption</h2>
<p>Diffie–Hellman turned into encryption. To send Alice a message m (a number mod p), Bob picks a fresh random r and sends the pair</p>
<p style="text-align:center"><strong>c₁ = g<sup>r</sup>, &nbsp; c₂ = m · h<sup>r</sup> (mod p).</strong></p>
<p>The number h<sup>r</sup> = g<sup>xr</sup> is a Diffie–Hellman secret shared by Bob and Alice: Alice gets it as c₁<sup>x</sup>, and divides it out of c₂.</p>
<div class="ex"><h4>Worked example</h4>
<p>Bob sends m = {m} with r = {r}. c₁ = 2<sup>4</sup> = <strong>{c1}</strong>. h<sup>4</sup> = 13<sup>4</sup> ≡ 18, so c₂ = 5 · 18 = 90 ≡ <strong>{c2}</strong>.</p>
<p>Alice computes c₁<sup>7</sup> = 16<sup>7</sup> ≡ 18, the same 18. Its inverse mod 23 is 9 (18·9 = 162 = 7·23 + 1), and 21 · 9 = 189 ≡ <strong>5</strong>. That is m.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Alice (x = 7) receives c₁ = {t_c1}, c₂ = {t_c2}. What is m?</p>
<details><summary>Answer</summary><p>c₁<sup>7</sup> ≡ {t_s}, its inverse is {pow(t_s, -1, p)}, and {t_c2} · {pow(t_s, -1, p)} ≡ 10. So m = 10 (Bob used r = 6).</p></details>
</div>
<p>The same r must never be used twice: if it is, c₂/c₂′ = m/m′, and knowing one message gives the other. ElGamal also lets anyone multiply a ciphertext by a number and so change the message in a known way; that is useful in voting schemes and dangerous everywhere else.</p>

<h2 id="schnorr">Schnorr signatures</h2>
<p>To sign a message m, Alice</p>
<ol>
<li>picks a fresh secret number k below q (the <em>nonce</em>) and computes R = g<sup>k</sup> mod p;</li>
<li>computes e = H(R, m), a hash of R and the message, as a number mod q;</li>
<li>computes s = k + e·x mod q. The signature is (R, s).</li>
</ol>
<p>Anyone with her public key h checks that <strong>g<sup>s</sup> ≡ R · h<sup>e</sup> (mod p)</strong>. It holds because g<sup>s</sup> = g<sup>k + ex</sup> = g<sup>k</sup> · (g<sup>x</sup>)<sup>e</sup>. The number s alone reveals nothing about x, because k is random and secret: it hides x the way a one-time pad hides a message.</p>
<div class="ex"><h4>Worked example</h4>
<p>Alice picks k = {k}, so R = 2<sup>3</sup> = <strong>{R}</strong>. A real hash gives a big number; here say e = {e}. Then s = 3 + 5·7 = 38 ≡ <strong>{s}</strong> (mod 11). The signature is (8, 5).</p>
<p>Check: g<sup>s</sup> = 2<sup>5</sup> = 32 ≡ 9. And R · h<sup>e</sup> = 8 · 13<sup>5</sup> ≡ 8 · 4 = 32 ≡ 9. They agree.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Alice signs another message with k = 5, and the hash gives e = 3. What is the signature, and how do you check it?</p>
<details><summary>Answer</summary><p>R = 2<sup>5</sup> ≡ {t_R}, s = 5 + 3·7 = 26 ≡ {t_sig} (mod 11). Check: 2<sup>{t_sig}</sup> ≡ {pow(g, t_sig, p)}, and {t_R} · 13<sup>3</sup> ≡ {t_R} · {pow(h, 3, p)} ≡ {t_R * pow(h, 3, p) % p}.</p></details>
</div>
<p>On an elliptic curve the same steps read R = kG, s = k + e·x, and the check sG = R + e·Q. That is EdDSA (Ed25519, Ed448). Bitcoin’s Schnorr signatures (BIP 340, 2021) are the same idea on its curve secp256k1. ECDSA, older and more common, was designed around Schnorr’s patent, which expired in 2008; its formulas are less direct (see <a href="puzzles-ec.html#signatures">the elliptic curves page</a>).</p>

<h2 id="why">Why it is secure</h2>
<p>A forger who could sign without x could be run twice with the same R but different hashes e and e′; two valid answers s and s′ give x = (s − s′)/(e − e′). So forging is as hard as the discrete logarithm, provided the hash behaves like a random function. This argument (Pointcheval and Stern’s <em>forking lemma</em>, 1996) is why Schnorr signatures are the textbook example of a signature with a clean proof.</p>
<p>The same algebra is the danger: the attacker’s trick in the proof is exactly what happens if Alice herself ever repeats a nonce.</p>

<h2 id="breaks">How it breaks</h2>
<ul>
<li><strong>A repeated nonce:</strong> two signatures with the same k and different messages give s₁ − s₂ = (e₁ − e₂)·x, so x = (s₁ − s₂)/(e₁ − e₂) mod q. One repetition reveals the key. Sony’s PlayStation 3 signed its software with ECDSA and the same nonce every time; the key was recovered and published in 2010.</li>
<li><strong>A weak or biased nonce:</strong> even a few predictable bits of k, over many signatures, give the key through lattice methods. Bad random number generators on Android phones led to Bitcoin thefts in 2013; timing leaks of a few bits broke smart cards and TPM chips (Minerva and TPM-Fail, 2019).</li>
<li><strong>A hash that leaves out R:</strong> if e = H(m) only, anyone can sign anything: pick any s, and set R = g<sup>s</sup> · h<sup>−e</sup>. The check passes. With R inside the hash, changing R changes e, and the trick fails.</li>
<li><strong>Several signers adding keys:</strong> if Alice and Bob sign together with the key h<sub>A</sub>·h<sub>B</sub>, Bob can pick his public key as g<sup>b</sup>/h<sub>A</sub> and sign alone (the rogue-key attack). Multi-signature schemes such as MuSig2 prevent it.</li>
<li><strong>A quantum computer</strong> computes discrete logarithms (Shor, 1994), so it breaks ElGamal, Schnorr and EdDSA. That is why this chain also signs with ML-DSA.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Nonces that cannot repeat:</strong> EdDSA takes k from a hash of a secret and the message (RFC 8032); ECDSA can do the same (RFC 6979). A broken random number generator then cannot leak the key.</li>
<li><strong>R and the public key inside the hash</strong> (EdDSA, BIP 340), so a signature is tied to one key and one message.</li>
<li><strong>Constant-time code,</strong> so no bit of k leaks through timing.</li>
<li><strong>Hybrid signatures</strong> against quantum computers: PrimeChain addresses (pchy2_) need both an Ed448 and an ML-DSA signature.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>A 256-bit group (p = 2q + 1, g = 4): far too big for any discrete logarithm method, so the keys below are safe from PARI. They fall anyway, to the two mistakes above. Here H(R, m) is SHA-256 of the text “R|m”, as a number mod q. Nothing is sent anywhere.</p>
<p class="small">p = <code class="num">{GROUP["p"]}</code><br>q = <code class="num">{GROUP["q"]}</code><br>g = {GROUP["g"]}</p>
<div class="ex"><h4>1. Two signatures, one nonce</h4>
<p>Alice signed two messages and used the same k twice (see: R is the same). Find her secret key x.</p>
<div id="sr-puzzle" class="small"></div>
<p><label>x <input id="sr-x" type="text" inputmode="numeric" size="40" placeholder="her secret key"></label> <button id="sr-check" type="button">Check</button> <button id="sr-new" type="button">New puzzle</button></p>
<p id="sr-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><div id="sr-hint"></div></details>
</div>
<div class="ex"><h4>2. A forgery when the hash leaves out R</h4>
<p>A careless program checks Schnorr signatures with e = H(m), the hash of the message only. Make a signature (R, s) on Mallory’s message that passes g<sup>s</sup> ≡ R·h<sup>e</sup>, without Alice’s key.</p>
<div id="sf-puzzle" class="small"></div>
<p><label>R <input id="sf-R" type="text" inputmode="numeric" size="40"></label></p>
<p><label>s <input id="sf-s" type="text" inputmode="numeric" size="40"></label> <button id="sf-check" type="button">Check</button> <button id="sf-new" type="button">New key</button></p>
<p id="sf-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><p class="small">Pick s first, then solve the check for R.</p><div id="sf-hint"></div></details>
</div>

<h2 id="onchain">On chain</h2>
<p>Recovering a Schnorr or EdDSA key from the public key alone is the discrete logarithm, and that is what the on-chain puzzles with prizes ask for: <a href="puzzles.html#ladder">in numbers mod p</a> and <a href="puzzles-ec.html#onchain">on elliptic curves</a>.</p>

<h3>Sources</h3>
<ul>
<li>T. ElGamal, “A public key cryptosystem and a signature scheme based on discrete logarithms”, IEEE Transactions on Information Theory 31, 1985.</li>
<li>C. P. Schnorr, “Efficient signature generation by smart cards”, Journal of Cryptology 4, 1991 (CRYPTO 1989).</li>
<li>D. Pointcheval and J. Stern, “Security arguments for digital signatures and blind signatures”, Journal of Cryptology 13, 2000 (EUROCRYPT 1996).</li>
<li>S. Josefsson and I. Liusvaara, RFC 8032: Edwards-curve Digital Signature Algorithm (Ed25519 and Ed448). <a href="https://www.rfc-editor.org/rfc/rfc8032">RFC 8032</a></li>
<li>P. Wuille, J. Nick and T. Ruffing, BIP 340: Schnorr signatures for secp256k1. <a href="https://github.com/bitcoin/bips/blob/master/bip-0340.mediawiki">BIP 340</a></li>
<li>fail0verflow, “Console hacking 2010: PS3 epic fail”, 27th Chaos Communication Congress, 2010.</li>
<li>J. Nick, T. Ruffing and Y. Seurin, “MuSig2: simple two-round Schnorr multi-signatures”, CRYPTO 2021.</li>
<li>P. Shor, “Algorithms for quantum computation: discrete logarithms and factoring”, FOCS 1994.</li>
</ul>
</div>

<script>
var SCHNORR_GROUP = {json.dumps(GROUP, separators=(",", ":"))};
</script>
<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-schnorr.js"></script>
'''

s = page("ElGamal and Schnorr signatures", "ElGamal encryption and Schnorr signatures: how they work, how a repeated nonce gives away the key, and practice in the browser.",
         sidebar("puzzles-schnorr.html"), article)
open(SITE + "/puzzles-schnorr.html", "w").write(s)
print("wrote", len(s), "bytes")
