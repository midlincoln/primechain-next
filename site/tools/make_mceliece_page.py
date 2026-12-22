#!/usr/bin/env python3
"""Builds site/puzzles-mceliece.html: code-based encryption (McEliece), with practice in the browser."""
import json
import os
import sys
from math import comb, log2

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402

# Bits are lists of 0/1. The Hamming code of length 7: positions 1..7, parity at 1, 2, 4, data at 3, 5, 6, 7.
G = [[1, 1, 1, 0, 0, 0, 0],
     [1, 0, 0, 1, 1, 0, 0],
     [0, 1, 0, 1, 0, 1, 0],
     [1, 1, 0, 1, 0, 0, 1]]
DATA = [3, 5, 6, 7]


def bits(v):
    return "".join(map(str, v))


def vecmat(v, M):  # row vector times matrix over GF(2)
    return [sum(v[i] * M[i][j] for i in range(len(v))) % 2 for j in range(len(M[0]))]


def matmul(A, B):
    return [vecmat(r, B) for r in A]


def add(a, b):
    return [(x + y) % 2 for x, y in zip(a, b)]


def locate(w):  # XOR of the positions (1..7) of the 1 bits: the error position, or 0
    s = 0
    for i, b in enumerate(w, 1):
        if b:
            s ^= i
    return s


def inverse(M):  # over GF(2), by Gauss–Jordan
    n = len(M)
    A = [r[:] + [int(i == j) for j in range(n)] for i, r in enumerate(M)]
    for c in range(n):
        r = next(r for r in range(c, n) if A[r][c])
        A[c], A[r] = A[r], A[c]
        for r in range(n):
            if r != c and A[r][c]:
                A[r] = add(A[r], A[c])
    return [r[n:] for r in A]


# Every codeword of G has XOR of positions 0, and the code corrects any single flipped bit.
for u in range(16):
    cw = vecmat([(u >> (3 - i)) & 1 for i in range(4)], G)
    assert locate(cw) == 0 and [cw[i - 1] for i in DATA] == [(u >> (3 - i)) & 1 for i in range(4)]
    for j in range(7):
        w = cw[:]
        w[j] ^= 1
        assert locate(w) == j + 1

# The worked example: S scrambles, π shuffles the columns, m = 1011, one error at public position 2.
S = [[1, 1, 0, 1],
     [0, 1, 1, 0],
     [1, 0, 1, 0],
     [0, 0, 1, 1]]
Sinv = inverse(S)
assert matmul(S, Sinv) == [[int(i == j) for j in range(4)] for i in range(4)]
PI = [3, 7, 1, 5, 2, 6, 4]  # column j of the public key is column PI[j-1] of S·G
assert sorted(PI) == list(range(1, 8))
SG = matmul(S, G)
Gpub = [[row[PI[j] - 1] for j in range(7)] for row in SG]
m = [1, 0, 1, 1]
e = [0, 1, 0, 0, 0, 0, 0]
mG = vecmat(m, Gpub)
c = add(mG, e)
# Decryption: undo π, find the flip, read the data bits, undo S.
cs = [0] * 7
for j in range(7):
    cs[PI[j] - 1] = c[j]
pos = locate(cs)
fixed = cs[:]
fixed[pos - 1] ^= 1
u = [fixed[i - 1] for i in DATA]
assert u == vecmat(m, S) and vecmat(u, Sinv) == m and pos == PI[1] == 7
assert sum(add(c, mG)) == 1 and c[1] != mG[1]
# Try it: Hamming decoding of a received word with one flip.
t_sent = vecmat([0, 1, 1, 0], G)
t_recv = t_sent[:]
t_recv[4] ^= 1
assert locate(t_recv) == 5

# Practice sizes for syndrome decoding: n bits, n - k = r parity checks, t errors.
SIZES = [{"n": 32, "r": 16, "t": 2}, {"n": 48, "r": 24, "t": 3}, {"n": 64, "r": 32, "t": 4}, {"n": 96, "r": 48, "t": 6}]
for z in SIZES:
    z["tries"] = round(comb(z["n"], z["t"]) / comb(z["r"], z["t"]), 1)  # Prange: expected number of tries
opts = "".join(f'<option value="{i}"{" selected" if z["n"] == 48 else ""}>n = {z["n"]}, t = {z["t"]}</option>' for i, z in enumerate(SIZES))
# The Prange cost for real sizes (n − k = m·t): the original 1978 parameters and the smallest Classic McEliece set.
orig = log2(comb(1024, 50) / comb(500, 50))
cm1 = log2(comb(3488, 64) / comb(768, 64))
assert 53 < orig < 54 and 142 < cm1 < 143

row = lambda r: "<code>" + bits(r) + "</code>"
mat = lambda M: "<br>".join(row(r) for r in M)

article = f'''<div class="article">
<h1>Code-based encryption: McEliece</h1>
<p class="lead">McEliece (1978) builds a public key from an error-correcting code. Anyone can encrypt by adding errors to a codeword; only the owner, who knows the hidden structure of the code, can remove them. No quantum algorithm is known to break it, it has stood for over 45 years, and its price is a public key of a quarter of a megabyte or more.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#codes">Codes that correct errors</a> · <a href="#hamming">A small code</a> · <a href="#scheme">The scheme</a> · <a href="#example">A worked example</a> · <a href="#hard">The attacker’s problem</a> · <a href="#goppa">Which code</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="codes">Codes that correct errors</h2>
<p>A binary linear code turns k message bits into n bits (n &gt; k) by multiplying by a k × n <em>generator matrix</em> G: the codeword is m·G, with arithmetic mod 2 (1 + 1 = 0). The same code is described by a <em>parity-check matrix</em> H, with n − k rows: a word w is a codeword exactly when H·w = 0. If a codeword c arrives with some bits flipped, w = c + e, then H·w = H·e. This value, the <em>syndrome</em>, depends only on the error.</p>
<p>A good code lets its owner find e from the syndrome, as long as e has at most t ones. For a random code nobody knows how to do that quickly. McEliece’s idea: take a code with a fast decoder, and publish it in a form that looks random.</p>
<p>The <a href="puzzles-rs.html">Reed–Solomon page</a> shows codes over larger alphabets; here every symbol is one bit.</p>

<h2 id="hamming">A small code: Hamming (7, 4)</h2>
<p>Hamming’s code (1950) sends 4 bits as 7. Number the positions 1 to 7; the bits at 3, 5, 6, 7 carry the data, and those at 1, 2, 4 are chosen so that <strong>the XOR of the positions of all the 1 bits is 0</strong>. The four rows of its generator matrix are</p>
<p style="text-align:center">{mat(G)}</p>
<p>(for the first row, 1 XOR 2 XOR 3 = 0). If one bit flips, at position j, the XOR of the positions becomes j: it points at the error. That is the whole decoder. Its parity-check matrix has the numbers 1 to 7 in binary as columns.</p>
<div class="ex"><h4>Try it</h4>
<p>A Hamming codeword arrives as <code>{bits(t_recv)}</code>, with at most one bit flipped. What was sent, and what were the four data bits?</p>
<details><summary>Answer</summary><p>The 1 bits are at positions {", ".join(str(i) for i, b in enumerate(t_recv, 1) if b)}, and their XOR is {locate(t_recv)}. Flipping bit {locate(t_recv)} gives <code>{bits(t_sent)}</code>; the data bits at 3, 5, 6, 7 are {bits([t_sent[i - 1] for i in DATA])}.</p></details>
</div>

<h2 id="scheme">The scheme</h2>
<p>Alice picks a code that corrects t errors, with generator matrix G and a fast decoder. She also picks a random invertible k × k matrix S and a random permutation P of the n positions. Then</p>
<ul>
<li><strong>public key:</strong> Ĝ = S·G·P, and the number t;</li>
<li><strong>secret key:</strong> S, G (with its decoder) and P.</li>
</ul>
<p>To encrypt k bits m, Bob picks a random error e with exactly t ones and sends <strong>c = m·Ĝ + e</strong>. Alice undoes the permutation: c·P<sup>−1</sup> = (m·S)·G + e·P<sup>−1</sup>, a codeword of her own code plus an error that still has t ones. Her decoder removes it and gives m·S; multiplying by S<sup>−1</sup> gives m.</p>
<p>Niederreiter’s version (1986) publishes a parity-check matrix instead, and the message is the error itself: the ciphertext is the syndrome H·e. Both versions are equally hard to break. Classic McEliece uses Niederreiter’s form, as a key-encapsulation method: e is random, and the shared key is a hash of it.</p>

<h2 id="example">A worked example</h2>
<div class="ex"><h4>Keys</h4>
<p>Alice uses the Hamming code above (t = 1) and a scrambler S:</p>
<p>S has rows {", ".join(row(r) for r in S)}, and S<sup>−1</sup> has rows {", ".join(row(r) for r in Sinv)};</p>
<p>and a shuffle P: column j of the public key is column π(j) of S·G, with π = ({", ".join(map(str, PI))}). Her public key is</p>
<p style="text-align:center">Ĝ = <br>{mat(Gpub)}</p>
<p>It no longer has the tidy pattern of the Hamming code. (Here that does not hide much; with real sizes it does.)</p>
</div>
<div class="ex"><h4>Encrypting and decrypting</h4>
<p>Bob sends m = <code>{bits(m)}</code>: the sum of rows 1, 3 and 4 of Ĝ is m·Ĝ = <code>{bits(mG)}</code>. He flips one bit, at position 2, and sends <strong>c = <code>{bits(c)}</code></strong>.</p>
<p>Alice puts each bit c<sub>j</sub> back at position π(j): <code>{bits(cs)}</code>. The XOR of the positions of its 1 bits is {pos}, so she flips bit {pos}: <code>{bits(fixed)}</code>. The data bits at 3, 5, 6, 7 are m·S = <code>{bits(u)}</code>, and m·S times S<sup>−1</sup> is <strong><code>{bits(vecmat(u, Sinv))}</code></strong>, Bob’s message.</p>
</div>
<p>With t = 1 an attacker can simply try the 7 possible flips and solve a small linear system for each; the hint to the second practice puzzle does the same by trying all 16 messages. Real parameters make the number of possible errors astronomically large.</p>

<h2 id="hard">The attacker’s problem</h2>
<p>Without the secret, the attacker holds a matrix that looks random, and must find an error of weight t with a given syndrome. For a general linear code this <em>syndrome decoding</em> problem is NP-complete (Berlekamp, McEliece and van Tilborg, 1978). That alone does not prove McEliece secure, since the code is not general, but more than 45 years of attacks have done no better than methods for random codes.</p>
<p>The best methods are <em>information-set decoding</em>. Prange’s version (1962): pick n − k positions at random and hope all t errors lie among them. Then H·e = s is a square linear system, solved in moments. The chance of a good guess is C(n − k, t)/C(n, t), so the expected number of tries is its inverse. Stern (1989) and many later refinements (Becker, Joux, May and Meurer, 2012, and others) allow a few errors outside the chosen positions and save a lot, but the cost still grows exponentially in t.</p>
<p>For McEliece’s original parameters (n = 1024, k = 524, t = 50) Prange needs about 2<sup>{orig:.0f}</sup> tries; Bernstein, Lange and Peters (2008) improved Stern’s method and broke these parameters in practice. For the smallest Classic McEliece parameters (n = 3488, t = 64) Prange would need about 2<sup>{cm1:.0f}</sup> tries, and the parameters are chosen so that the best known attacks stay at least as hard as breaking AES-128.</p>
<p>Against a quantum computer, Grover’s search speeds up the guessing, roughly taking a square root of the number of tries; no attack like Shor’s against RSA is known. The larger parameter sets allow for this.</p>

<h2 id="goppa">Which code</h2>
<p>McEliece used <strong>binary Goppa codes</strong> (Goppa, 1970). One is fixed by a polynomial g of degree t and n distinct elements of the field with 2<sup>m</sup> elements; it corrects t errors with Patterson’s algorithm (1975). A binary Goppa code is a relative of Reed–Solomon: take a (generalized) Reed–Solomon code over the larger field and keep only the codewords made of 0s and 1s. That step seems to wipe out the structure an attacker could use.</p>
<p>Many people tried to replace Goppa codes by codes with smaller keys, and most failed:</p>
<ul>
<li>Niederreiter’s original proposal used generalized Reed–Solomon codes. Sidelnikov and Shestakov (1992) recovered the secret structure from the public key in polynomial time.</li>
<li>Sidelnikov’s own scheme with Reed–Muller codes fell to Minder and Shokrollahi (2007).</li>
<li>Several schemes with compact, quasi-cyclic keys were broken by algebraic attacks; others survive. HQC and BIKE use random-looking quasi-cyclic codes instead of hidden algebraic ones.</li>
</ul>
<p>Goppa codes themselves have no known structural attack. A 2011 result can tell Goppa codes of very high rate from random codes; it does not apply to the parameters in use and gives no attack.</p>

<h2 id="breaks">How it breaks</h2>
<ul>
<li><strong>The same message sent twice:</strong> c₁ + c₂ = e₁ + e₂, so the positions where c₁ and c₂ agree are almost certainly free of errors. Choose k of them and solve for m (Berson, 1997). Related messages leak the same way.</li>
<li><strong>Changing a ciphertext:</strong> adding a row of Ĝ to c gives a valid ciphertext of a related message. Flipping bits of c and watching whether decryption still succeeds tells an attacker where the errors are (a reaction attack). Plain McEliece must never be used without a fix.</li>
<li><strong>The message in plain sight:</strong> if Ĝ is written in systematic form (the first k columns form the identity), the first k bits of c are m with a few bits flipped.</li>
<li><strong>A code with too much structure:</strong> Reed–Solomon and Reed–Muller codes as above.</li>
<li><strong>Parameters too small:</strong> the 1978 parameters, broken in 2008.</li>
<li><strong>Timing:</strong> a decoder whose running time depends on the error leaks it.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>A key-encapsulation method</strong> instead of encrypting messages directly: e is random, the key is a hash of e and c, and the decryptor checks the ciphertext is well formed and otherwise returns a pseudorandom key. This stops the resend, change and reaction attacks.</li>
<li><strong>Goppa codes and large parameters:</strong> Classic McEliece public keys range from about 261 KB (n = 3488, t = 64) to about 1.36 MB (n = 8192, t = 128). The ciphertexts are small, about 100 to 250 bytes, and encryption is fast.</li>
<li><strong>Constant-time decoding.</strong></li>
<li><strong>Choice of standard:</strong> Classic McEliece reached the fourth round of NIST’s post-quantum process. In March 2025 NIST selected HQC, another code-based key-encapsulation method with keys of a few kilobytes, as a second standard beside ML-KEM (see <a href="puzzles-lattice.html">lattices</a>).</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>Two puzzles your browser makes and checks; it can also solve them. Nothing is sent anywhere.</p>
<div class="ex"><h4>1. Syndrome decoding</h4>
<p>A random parity-check matrix H (n − k = n/2 rows of n bits) and a syndrome s. Find an error e with at most t ones such that H·e = s, that is: s is the sum (XOR) of the columns of H at the error positions. Columns are numbered from 0 on the left; s is written as a column read from top to bottom.</p>
<p><label>Size <select id="mc-sd-size">{opts}</select></label> <button id="mc-sd-new" type="button">New puzzle</button></p>
<div id="mc-sd-puzzle" class="small"></div>
<p><label>Error positions <input id="mc-sd-e" type="text" size="30" placeholder="for example 3, 17, 40"></label> <button id="mc-sd-check" type="button">Check</button> <button id="mc-sd-solve" type="button">Solve it for me</button></p>
<p id="mc-sd-out" class="small" aria-live="polite"></p>
<details><summary>Hint: Prange’s method in Python</summary><div id="mc-sd-hint"></div></details>
</div>
<p>“Solve it for me” runs Prange’s method: it guesses n − k columns and solves a linear system. Each step up in size multiplies the expected number of tries; for real sizes the number has more than 40 digits.</p>
<div class="ex"><h4>2. Decrypt with the secret key</h4>
<p>A toy McEliece key with the Hamming (7, 4) code, as in the worked example. You get the ciphertext and the secret key. Find the 4-bit message m.</p>
<div id="mc-toy-puzzle" class="small"></div>
<p><label>m <input id="mc-toy-m" type="text" size="8" placeholder="4 bits"></label> <button id="mc-toy-check" type="button">Check</button> <button id="mc-toy-solve" type="button">Solve it for me</button> <button id="mc-toy-new" type="button">New key</button></p>
<p id="mc-toy-out" class="small" aria-live="polite"></p>
<details><summary>Hint: without the secret key, in Python</summary><p class="small">With t = 1 the attacker tries all 16 messages and keeps the one whose codeword is at most one bit from c.</p><div id="mc-toy-hint"></div></details>
</div>

<h2 id="onchain">On chain</h2>
<p>There are no code-based puzzles on chain yet. The on-chain puzzles with prizes are discrete logarithms: <a href="puzzles.html#ladder">in numbers mod p</a> and <a href="puzzles-ec.html#onchain">on elliptic curves</a>. PrimeChain Next uses no codes and no McEliece: its hybrid addresses (pchy2_) sign with ML-DSA-65 together with Ed448, and its hashes are SHA3-256.</p>

<h3>Sources</h3>
<ul>
<li>R. J. McEliece, “A public-key cryptosystem based on algebraic coding theory”, DSN Progress Report 42-44, Jet Propulsion Laboratory, 1978.</li>
<li>E. R. Berlekamp, R. J. McEliece and H. C. A. van Tilborg, “On the inherent intractability of certain coding problems”, IEEE Transactions on Information Theory 24, 1978.</li>
<li>R. W. Hamming, “Error detecting and error correcting codes”, Bell System Technical Journal 29, 1950.</li>
<li>E. Prange, “The use of information sets in decoding cyclic codes”, IRE Transactions on Information Theory 8, 1962.</li>
<li>J. Stern, “A method for finding codewords of small weight”, Coding Theory and Applications, LNCS 388, 1989.</li>
<li>N. J. Patterson, “The algebraic decoding of Goppa codes”, IEEE Transactions on Information Theory 21, 1975.</li>
<li>H. Niederreiter, “Knapsack-type cryptosystems and algebraic coding theory”, Problems of Control and Information Theory 15, 1986.</li>
<li>V. M. Sidelnikov and S. O. Shestakov, “On insecurity of cryptosystems based on generalized Reed–Solomon codes”, Discrete Mathematics and Applications 2, 1992.</li>
<li>L. Minder and A. Shokrollahi, “Cryptanalysis of the Sidelnikov cryptosystem”, EUROCRYPT 2007.</li>
<li>T. A. Berson, “Failure of the McEliece public-key cryptosystem under message-resend and related-message attack”, CRYPTO 1997.</li>
<li>D. J. Bernstein, T. Lange and C. Peters, “Attacking and defending the McEliece cryptosystem”, PQCrypto 2008.</li>
<li>A. Becker, A. Joux, A. May and A. Meurer, “Decoding random binary linear codes in 2<sup>n/20</sup>: how 1 + 1 = 0 improves information set decoding”, EUROCRYPT 2012.</li>
<li>Classic McEliece team, Classic McEliece specification and parameters. <a href="https://classic.mceliece.org/">classic.mceliece.org</a></li>
<li>NIST IR 8545, “Status report on the fourth round of the NIST post-quantum cryptography standardization process”, March 2025.</li>
</ul>
</div>

<script>
var MC_SIZES = {json.dumps(SIZES, separators=(",", ":"))};
var MC_HAMMING = {json.dumps({"G": G, "data": DATA}, separators=(",", ":"))};
</script>
<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-mceliece.js"></script>
'''

s = page("Code-based encryption: McEliece", "McEliece encryption: a public key from a disguised error-correcting code, syndrome decoding, and practice in the browser.",
         sidebar("puzzles-mceliece.html"), article)
open(SITE + "/puzzles-mceliece.html", "w").write(s)
print("wrote", len(s), "bytes")
