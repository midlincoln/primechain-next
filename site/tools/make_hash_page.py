#!/usr/bin/env python3
"""Builds site/puzzles-hash.html: hash functions and commitments, with practice in the browser."""
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402

ABC = hashlib.sha256(b"abc").hexdigest()
ABD = hashlib.sha256(b"abd").hexdigest()
assert ABC == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"  # FIPS 180 test vector
ABC3 = hashlib.sha3_256(b"abc").hexdigest()
assert ABC3 == "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"  # FIPS 202 test vector
DIE = [(str(i), hashlib.sha256(str(i).encode()).hexdigest()) for i in range(1, 7)]

POW_SIZES = [8, 12, 16, 20, 24, 28, 32]
COLL_SIZES = [16, 24, 32, 40, 48]
pow_opts = "".join(f'<option value="{b}"{" selected" if b == 16 else ""}>{b} bits</option>' for b in POW_SIZES)
coll_opts = "".join(f'<option value="{b}"{" selected" if b == 24 else ""}>{b} bits</option>' for b in COLL_SIZES)
die_rows = "".join(f"<tr><td>{i}</td><td><code>{h[:16]}…</code></td></tr>" for i, h in DIE)

article = f'''<div class="article">
<h1>Hash functions and commitments</h1>
<p class="lead">A hash function turns any data into a short fingerprint that nobody can steer. It needs no number theory and no key, yet almost everything else depends on it: signatures hash what they sign, blocks are chained by hashes, addresses are hashes of keys, and the puzzle claims on this chain are hash commitments.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#what">What a hash function is</a> · <a href="#birthday">The birthday bound</a> · <a href="#uses">What hashes are used for</a> · <a href="#commit">Commitments</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="what">What a hash function is</h2>
<p>A function H that takes input of any length and returns a fixed number of bits: 256 for SHA-256 (NSA, 2001) and SHA3-256 (Keccak, by Bertoni, Daemen, Peeters and Van Assche; chosen by NIST in 2012). It is fast to compute and public: there is no secret. One changed letter changes everything:</p>
<p class="small">SHA-256(“abc”) = <code class="num">{ABC}</code><br>SHA-256(“abd”) = <code class="num">{ABD}</code></p>
<p>Three properties are asked of it. For a 256-bit hash, the best known attacks are no better than guessing:</p>
<table class="ladder">
<tr><th>Property</th><th>Meaning</th><th>Work by guessing</th></tr>
<tr><td>Preimage resistance</td><td>given a hash, find any input with that hash</td><td>2<sup>256</sup></td></tr>
<tr><td>Second preimage resistance</td><td>given an input, find another with the same hash</td><td>2<sup>256</sup></td></tr>
<tr><td>Collision resistance</td><td>find any two inputs with the same hash</td><td>2<sup>128</sup></td></tr>
</table>
<p>Try it in a terminal: <code>printf '%s' abc | sha256sum</code>, or <code>sha3sum -a 256</code> where it is installed.</p>

<h2 id="birthday">The birthday bound</h2>
<p>Why is a collision so much cheaper? In a room of 23 people, two share a birthday with probability above one half, although there are 365 days: 23 people make 253 pairs. In the same way, after about 2<sup>n/2</sup> random inputs to an n-bit hash, two of them very likely collide. So a 256-bit hash gives 128-bit collision resistance, and a hash used for signatures needs twice the bits of the security wanted. The practice below lets you watch it: a collision on the first 32 bits takes about 2<sup>16</sup> = 65536 tries, a matching 32-bit prefix about 2<sup>32</sup>.</p>

<h2 id="uses">What hashes are used for</h2>
<ul>
<li><strong>Signatures:</strong> RSA, Schnorr and ML-DSA sign a hash of the message. A collision would let one signature cover two documents.</li>
<li><strong>Chains and trees:</strong> each block names the hash of the one before, so changing an old block changes every hash after it. A Merkle tree (Merkle, 1979) hashes pairs of hashes up to one root, so one item can be proved to belong with a few hashes.</li>
<li><strong>Addresses:</strong> on this chain an address is the first 40 hex digits of SHA3-256 of the public key.</li>
<li><strong>Proof of work:</strong> find an input whose hash starts with many zero bits (Back’s Hashcash, 1997, against spam; Bitcoin, 2008). Each extra bit doubles the expected work, and anyone checks the answer with one hash. PrimeChain’s mining is different: miners search for primes instead.</li>
<li><strong>Passwords:</strong> a server stores a slow, salted hash (bcrypt, scrypt, Argon2), not the password.</li>
<li><strong>Randomness everyone can check:</strong> this chain picks each puzzle’s target from a block hash, so nobody knew the answer in advance.</li>
</ul>

<h2 id="commit">Commitments</h2>
<p>A commitment is a sealed envelope: you publish c = H(salt, value) now, and reveal salt and value later; anyone recomputes the hash. It must be</p>
<ul>
<li><strong>hiding:</strong> c tells nothing about the value. That is what the salt is for: without one, a commitment to a die roll is one of six known hashes, and anyone can look it up:</li>
</ul>
<table class="ladder"><tr><th>Roll</th><th>SHA-256 of the roll alone</th></tr>{die_rows}</table>
<ul>
<li><strong>binding:</strong> you cannot open it to a different value. That would need two inputs with the same hash, a collision.</li>
</ul>
<p>Commitments let people act in turn without trusting each other: sealed bids in an auction, a coin flipped over the phone (Blum, 1981), and claims to a puzzle on this chain (see <a href="#onchain">below</a>).</p>

<h2 id="breaks">How it breaks</h2>
<ul>
<li><strong>MD5</strong> (1992): collisions found by Wang and others in 2004, now in seconds. In 2012 the Flame malware used an MD5 collision to pass as signed by Microsoft.</li>
<li><strong>SHA-1</strong> (1995): the first collision, two different PDF files with one hash, in 2017 (Stevens and others, about 2<sup>63</sup> work, “SHAttered”); collisions with chosen beginnings in 2020 (Leurent and Peyrin, “SHA-1 is a Shambles”), enough to forge PGP keys. Git and web certificates have moved away from it.</li>
<li><strong>Length extension:</strong> SHA-256 and the other hashes built the Merkle–Damgård way let anyone compute H(secret ∥ m ∥ padding ∥ more) from H(secret ∥ m) without the secret. Using H(secret ∥ m) as a message authentication code is therefore broken; HMAC, or SHA-3, is not.</li>
<li><strong>Too few bits:</strong> any hash cut to t bits collides after about 2<sup>t/2</sup> tries, whatever its design. The practice below does exactly this.</li>
<li><strong>Fast hashes for passwords:</strong> a graphics card tries billions of SHA-256 guesses a second, so stolen unsalted hashes of common passwords fall at once.</li>
<li><strong>A quantum computer</strong> speeds up a preimage search with Grover’s algorithm from 2<sup>256</sup> to about 2<sup>128</sup> steps, and helps little with collisions. Hashes survive with their sizes as they are, which is why hash-based signatures are a post-quantum choice.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Current hashes:</strong> SHA-256, SHA-512, SHA3-256 or BLAKE2/BLAKE3; never MD5 or SHA-1 where an attacker chooses inputs.</li>
<li><strong>Domain separation:</strong> every use hashes a different label first, so a hash made for one purpose can never be passed off as another. Hashes on this chain start with such a label, for example “primechain-next/puzzle-commitment”.</li>
<li><strong>HMAC</strong> for keyed hashing, and slow salted hashes for passwords.</li>
<li><strong>Enough bits:</strong> 256 for collision resistance at the 128-bit level.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>SHA-256 from your browser; nothing is sent anywhere, and there is no prize. So that answers from another visit do not count, every message must start with this visit’s prefix <code class="hs-ch">…</code>.</p>
<div class="ex"><h4>1. Proof of work</h4>
<p>Find a message that starts with <code class="hs-ch">…</code> and whose SHA-256 starts with t zero bits.</p>
<p><label>t <select id="hp-size">{pow_opts}</select></label></p>
<p><label>Message <input id="hp-m" type="text" size="40" placeholder="starts with the prefix"></label> <button id="hp-check" type="button">Check</button> <button id="hp-solve" type="button">Mine it for me</button></p>
<p id="hp-out" class="small" aria-live="polite"></p>
<details><summary>In a terminal with Python</summary><div id="hp-cmd"></div></details>
</div>
<div class="ex"><h4>2. A collision on the first t bits</h4>
<p>Find two different messages, both starting with <code class="hs-ch">…</code>, whose SHA-256 hashes agree in their first t bits. By the birthday bound this takes about 2<sup>t/2</sup> hashes, not 2<sup>t</sup>.</p>
<p><label>t <select id="hc-size">{coll_opts}</select></label></p>
<p><label>First <input id="hc-a" type="text" size="30"></label> <label>Second <input id="hc-b" type="text" size="30"></label></p>
<p><button id="hc-check" type="button">Check</button> <button id="hc-solve" type="button">Find one for me</button></p>
<p id="hc-out" class="small" aria-live="polite"></p>
<details><summary>In a terminal with Python</summary><div id="hc-cmd"></div></details>
</div>
<p>The browser stops at 20 bits for proof of work and 32 bits for collisions; the Python goes further. Bitcoin’s blocks need about 80 zero bits today. A collision on all 256 bits of SHA-256 would need about 2<sup>128</sup> hashes: no one has ever found one.</p>
<div class="ex"><h4>3. A commitment to a die roll</h4>
<p>The page has rolled a die and committed to it with a random salt. Guess, then open the commitment and check it yourself.</p>
<p id="hd-commit" class="small"></p>
<p><label>Your guess <select id="hd-guess"><option>1</option><option>2</option><option>3</option><option>4</option><option>5</option><option>6</option></select></label> <button id="hd-reveal" type="button">Open</button> <button id="hd-new" type="button">Roll again</button></p>
<div id="hd-out" class="small" aria-live="polite"></div>
</div>

<h2 id="onchain">On chain</h2>
<p>A claim to a <a href="puzzles.html#ladder">puzzle with a prize</a> has two steps, and the first is a commitment. The wallet sends</p>
<p style="text-align:center"><strong>SHA3-256(“primechain-next/puzzle-commitment”, network, puzzle, solver’s address, salt, answer)</strong></p>
<p>with a small deposit, and at least one block later reveals the salt and the answer. Validators recompute the hash and check the answer. The earliest commitment with a valid reveal wins.</p>
<p>Why not send the answer at once? Because a transaction is visible before it is in a block, and anyone could copy the answer and race to be first. A commitment hides the answer (hiding), cannot be changed into another (binding), and names the solver: a copied commitment is refused, and only the address inside it can reveal.</p>

<h3>Sources</h3>
<ul>
<li>NIST, FIPS 180-4: Secure Hash Standard (SHA-1, SHA-2), 2015. NIST, FIPS 202: SHA-3 Standard, 2015.</li>
<li>R. Merkle, “A certified digital signature”, CRYPTO 1989 (written 1979). I. Damgård, “A design principle for hash functions”, CRYPTO 1989.</li>
<li>X. Wang and H. Yu, “How to break MD5 and other hash functions”, EUROCRYPT 2005.</li>
<li>M. Stevens, E. Bursztein, P. Karpman, A. Albertini and Y. Markov, “The first collision for full SHA-1”, CRYPTO 2017. <a href="https://shattered.io/">shattered.io</a></li>
<li>G. Leurent and T. Peyrin, “SHA-1 is a Shambles”, USENIX Security 2020.</li>
<li>M. Bellare, R. Canetti and H. Krawczyk, “Keying hash functions for message authentication” (HMAC), CRYPTO 1996.</li>
<li>M. Blum, “Coin flipping by telephone”, CRYPTO 1981.</li>
<li>A. Back, “Hashcash: a denial of service counter-measure”, 2002 (proposed 1997). S. Nakamoto, “Bitcoin: a peer-to-peer electronic cash system”, 2008.</li>
<li>L. Grover, “A fast quantum mechanical algorithm for database search”, STOC 1996.</li>
</ul>
</div>

<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-hash.js"></script>
'''

s = page("Hash functions and commitments", "Hash functions and commitments: what they promise, how MD5 and SHA-1 broke, how puzzle claims use them, and practice in the browser.",
         sidebar("puzzles-hash.html"), article)
open(SITE + "/puzzles-hash.html", "w").write(s)
print("wrote", len(s), "bytes")
