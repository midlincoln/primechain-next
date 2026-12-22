#!/usr/bin/env python3
"""Builds site/puzzles-aes.html: block ciphers and AES, with practice in the browser."""
import html
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402


# --- AES from first principles (FIPS 197), so every number on the page is computed here ---
def xtime(a):
    return ((a << 1) ^ (0x1B if a & 0x80 else 0)) & 0xFF


def gmul(a, b):
    r = 0
    while b:
        if b & 1:
            r ^= a
        a, b = xtime(a), b >> 1
    return r


def ginv(a):  # by search: the byte b with a·b = 1 (0 for 0)
    return next((b for b in range(1, 256) if gmul(a, b) == 1), 0)


def rotl(b, r):
    return ((b << r) | (b >> (8 - r))) & 0xFF


def affine(b):
    return b ^ rotl(b, 1) ^ rotl(b, 2) ^ rotl(b, 3) ^ rotl(b, 4) ^ 0x63


SBOX = [affine(ginv(a)) for a in range(256)]
assert SBOX[:4] == [0x63, 0x7C, 0x77, 0x7B] and len(set(SBOX)) == 256  # the first row of FIPS 197's table; a permutation


def mix_column(c):
    a0, a1, a2, a3 = c
    return [gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3, a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3,
            a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3), gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2)]


def aes128(key, block):
    w = [list(key[4 * i:4 * i + 4]) for i in range(4)]
    rcon = 1
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [SBOX[x] for x in t[1:] + t[:1]]
            t[0] ^= rcon
            rcon = xtime(rcon)
        w.append([a ^ b for a, b in zip(w[i - 4], t)])
    s = [b ^ k for b, k in zip(block, sum(w[0:4], []))]  # state as 16 bytes, column by column
    for r in range(1, 11):
        s = [SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]  # ShiftRows: row i moves left by i
        if r < 10:
            s = sum((mix_column(s[4 * j:4 * j + 4]) for j in range(4)), [])
        s = [b ^ k for b, k in zip(s, sum(w[4 * r:4 * r + 4], []))]
    return bytes(s)


# Worked example 1: the S-box value of 53 (FIPS 197, section 5.1.1).
X = 0x53
XI = ginv(X)
assert XI == 0xCA and gmul(X, XI) == 1 and SBOX[X] == 0xED
ROTS = [rotl(XI, r) for r in range(1, 5)]
assert affine(XI) == 0xED
# Worked example 2: MixColumns on one column (the usual test column db 13 53 45 → 8e 4d a1 bc).
COL = [0xDB, 0x13, 0x53, 0x45]
MIXED = mix_column(COL)
assert MIXED == [0x8E, 0x4D, 0xA1, 0xBC]
X2DB, X3_13 = gmul(0xDB, 2), gmul(0x13, 3)
assert (X2DB, X3_13) == (0xAD, 0x35) and xtime(0xDB) == 0xAD and (0xDB << 1) == 0x1B6
assert X2DB ^ X3_13 == 0x98 and 0x98 ^ 0x53 == 0xCB and 0xCB ^ 0x45 == 0x8E
# Try it: 57 · 13 = fe (the example of FIPS 197, section 4.2.1).
CHAIN = [0x57]
for _ in range(4):
    CHAIN.append(xtime(CHAIN[-1]))
assert CHAIN == [0x57, 0xAE, 0x47, 0x8E, 0x07]
assert gmul(0x57, 0x13) == 0xFE == CHAIN[0] ^ CHAIN[1] ^ CHAIN[4]
# The whole cipher: FIPS 197, appendix C.1.
KEY = bytes(range(16))
PT = bytes.fromhex("00112233445566778899aabbccddeeff")
CT = aes128(KEY, PT)
assert CT.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"
FIPS_CMD = ("python3 -c \"import sys; sys.stdout.buffer.write(bytes.fromhex('" + PT.hex() + "'))\" |\n"
            "  openssl enc -aes-128-ecb -K " + KEY.hex() + " -nopad | od -An -tx1 -v")
ECB_CMD = ("printf '%s' 'ATTACK AT DAWN. ATTACK AT DAWN. ' | openssl enc -aes-128-ecb -K " + KEY.hex() + " -nopad | od -An -tx1 -v\n"
           "printf '%s' 'ATTACK AT DAWN. ATTACK AT DAWN. ' | openssl enc -aes-128-cbc -K " + KEY.hex() + " -iv 0f0e0d0c0b0a09080706050403020100 -nopad | od -An -tx1 -v")


def h2(b):
    return f"{b:02x}"


def cmd(text):
    return '<pre class="cmd"><code>' + html.escape(text) + "</code></pre>"


SIZES = [8, 12, 16, 20, 24, 28]
opts = "".join(f'<option value="{b}"{" selected" if b == 16 else ""}>{b} bits</option>' for b in SIZES)
rot_rows = "".join(f"<tr><td>rotated left by {r}</td><td><code>{ROTS[r - 1]:08b}</code></td></tr>" for r in range(1, 5))

article = f'''<div class="article">
<h1>Block ciphers and AES</h1>
<p class="lead">Public keys are slow, so they are used only to agree on a secret key; the data itself is encrypted with a fast secret-key cipher. Almost always that cipher is AES, chosen by an open competition in 2000. AES has resisted every attack for a quarter of a century. The failures happen around it: in how it is used, and in how it is built into chips and programs.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#what">What a block cipher is</a> · <a href="#aes">Inside AES</a> · <a href="#modes">Modes: how to encrypt more than one block</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="what">What a block cipher is</h2>
<p>A block cipher takes a key and a block of fixed size (128 bits, 16 bytes, for AES) and returns a block of the same size. For each key it is a <em>permutation</em>: a shuffle of all 2<sup>128</sup> possible blocks, which the key holder can undo. Without the key, the shuffle should look like one picked at random. That is the whole promise.</p>
<p>Shannon (1949) named the two things a cipher has to do. <strong>Confusion:</strong> each output bit should depend on the key in a complicated way. <strong>Diffusion:</strong> changing one input bit should change about half the output bits. Ciphers get both by repeating a simple round many times: a small nonlinear substitution, then a linear mixing step that spreads each change across the block, then a key added in. This is a <em>substitution–permutation network</em>.</p>
<p>The first public standard was DES (1977), with 64-bit blocks and a 56-bit key. In 1998 the EFF’s machine Deep Crack, built for about 250,000 dollars, found a DES key in 56 hours by trying keys. Triple DES (three DES operations with two or three keys) bought time, but it is slow and its 64-bit blocks are too small; NIST has disallowed it for new encryption since 2023. AES replaced both.</p>

<h2 id="aes">Inside AES</h2>
<p>AES is the cipher Rijndael, by Joan Daemen and Vincent Rijmen, chosen by NIST after an open competition and published as FIPS 197 in 2001. The 16 bytes are arranged as a 4×4 square. Keys have 128, 192 or 256 bits, with 10, 12 or 14 rounds. Each round does four steps:</p>
<ol>
<li><strong>SubBytes:</strong> each byte is replaced using a fixed table, the S-box. This is the only nonlinear step.</li>
<li><strong>ShiftRows:</strong> row i of the square moves i places to the left.</li>
<li><strong>MixColumns:</strong> each column of four bytes is multiplied by a fixed matrix, so every byte of a column affects all four. (The last round leaves this out.)</li>
<li><strong>AddRoundKey:</strong> a 16-byte round key, derived from the key, is added with XOR.</li>
</ol>
<p>After two rounds every output byte depends on every input byte. The arithmetic is in the field GF(2<sup>8</sup>): bytes are polynomials with bits as coefficients, added by XOR and multiplied modulo x<sup>8</sup> + x<sup>4</sup> + x<sup>3</sup> + x + 1. Multiplying by 2 (by x) is a shift left; if a bit falls off the top, XOR with 1b. This step is called <em>xtime</em>.</p>
<div class="ex"><h4>Worked example: one S-box value</h4>
<p>The S-box sends a byte to its inverse in GF(2<sup>8</sup>), and then through a fixed affine map, so that it has no simple algebraic form. Take the byte {h2(X)}. Its inverse is <strong>{h2(XI)}</strong>: {h2(X)} · {h2(XI)} = 1 in the field.</p>
<p>The affine map XORs the byte with four rotations of itself and with 63:</p>
<table class="ladder"><tr><td>{h2(XI)}</td><td><code>{XI:08b}</code></td></tr>{rot_rows}<tr><td>63</td><td><code>{0x63:08b}</code></td></tr><tr><th>XOR of all six</th><th><code>{SBOX[X]:08b}</code> = {h2(SBOX[X])}</th></tr></table>
<p>So S({h2(X)}) = <strong>{h2(SBOX[X])}</strong>, which is the entry in row 5, column 3 of the table in FIPS 197.</p>
</div>
<div class="ex"><h4>Worked example: MixColumns on one column</h4>
<p>The column ({", ".join(h2(b) for b in COL)}) becomes ({", ".join(h2(b) for b in MIXED)}). The first byte is 2·db ⊕ 3·13 ⊕ 53 ⊕ 45:</p>
<ul>
<li>2·db: db shifted left is 1b6; a bit fell off the top, so XOR with 11b: <strong>{h2(X2DB)}</strong>.</li>
<li>3·13 = 2·13 ⊕ 13 = 26 ⊕ 13 = <strong>{h2(X3_13)}</strong>.</li>
<li>{h2(X2DB)} ⊕ {h2(X3_13)} = 98, 98 ⊕ 53 = cb, cb ⊕ 45 = <strong>{h2(MIXED[0])}</strong>.</li>
</ul>
</div>
<div class="ex"><h4>Try it</h4>
<p>Compute 57 · 13 in GF(2<sup>8</sup>). Hint: 13 = 10 ⊕ 2 ⊕ 1, so apply xtime four times to 57.</p>
<details><summary>Answer</summary><p>xtime gives 57 → {h2(CHAIN[1])} → {h2(CHAIN[2])} → {h2(CHAIN[3])} → {h2(CHAIN[4])}, that is 2·57, 4·57, 8·57 and 10·57. Then 57 · 13 = 57 ⊕ {h2(CHAIN[1])} ⊕ {h2(CHAIN[4])} = <strong>fe</strong>. This is the example in FIPS 197.</p></details>
</div>
<p>The whole cipher, with the key 000102…0f and the block 00112233…ff, gives <code>{CT.hex()}</code> (the test vector in appendix C.1 of FIPS 197). Check it in a terminal:</p>
{cmd(FIPS_CMD)}

<h2 id="modes">Modes: how to encrypt more than one block</h2>
<p>A block cipher encrypts 16 bytes. A <em>mode</em> says how to encrypt a message of any length, and the mode matters as much as the cipher.</p>
<ul>
<li><strong>ECB</strong> encrypts each block on its own. Equal blocks give equal ciphertexts, so patterns show through: an image of the Linux penguin encrypted with ECB is still clearly a penguin. ECB should not be used for data.</li>
<li><strong>CBC</strong> XORs each block with the previous ciphertext block before encrypting, starting from a random IV. Equal blocks no longer look equal, but CBC needs padding, and it does not detect changes.</li>
<li><strong>CTR</strong> encrypts a counter (a nonce, then 1, 2, 3, …) to make a <em>keystream</em>, and XORs it with the message, like a one-time pad. It needs no padding and runs in parallel. The same key and nonce must never be used twice: two messages under one keystream give C₁ ⊕ C₂ = P₁ ⊕ P₂.</li>
<li><strong>GCM</strong> is CTR plus an authentication tag computed in another field, GF(2<sup>128</sup>). It is <em>authenticated encryption</em>: a changed ciphertext is refused before decryption. It is what TLS 1.3 and most new systems use, together with ChaCha20-Poly1305.</li>
</ul>
<p>In a terminal, ECB shows the repeat and CBC hides it:</p>
{cmd(ECB_CMD)}

<h2 id="breaks">How it breaks</h2>
<ul>
<li><strong>Short keys:</strong> 56-bit DES fell to brute force in 1998. Each key bit doubles the work, so 128 bits is far out of reach: the practice below lets you feel the difference between 16 and 28 bits.</li>
<li><strong>The best attack on AES itself</strong> (the biclique attack of Bogdanov, Khovratovich and Rechberger, 2011) recovers a key in about 2<sup>126</sup> steps instead of 2<sup>128</sup>. That is a theoretical result, of no use in practice.</li>
<li><strong>ECB:</strong> repeated blocks, and the ability to cut and paste blocks between messages.</li>
<li><strong>A repeated nonce in CTR or GCM:</strong> the XOR of the messages leaks, and in GCM the authentication key can be recovered, so anyone can forge messages (Joux, 2006). Servers that repeated GCM nonces were found on the internet in 2016.</li>
<li><strong>Padding oracles:</strong> if a server answers “bad padding” differently from “bad message” for CBC, an attacker can decrypt anything by sending altered ciphertexts and watching the answers (Vaudenay, 2002). This broke parts of SSL and TLS more than once (Lucky Thirteen in 2013, POODLE in 2014).</li>
<li><strong>Small blocks:</strong> with 64-bit blocks, ciphertext blocks repeat after about 2<sup>32</sup> blocks by the <a href="puzzles-hash.html#birthday">birthday bound</a>, and leak. Sweet32 (2016) used this against Triple DES in HTTPS.</li>
<li><strong>Side channels:</strong> table-based AES in software reads memory at addresses that depend on the key. Bernstein (2005) recovered AES keys over a network from timing alone, because of the processor cache.</li>
<li><strong>A quantum computer</strong> with Grover’s algorithm searches 2<sup>128</sup> keys in about 2<sup>64</sup> steps. That is why AES-256 is chosen for the long term: 2<sup>128</sup> quantum steps is still far out of reach.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Authenticated encryption</strong> (AES-GCM, ChaCha20-Poly1305), so that changed ciphertexts are refused and there is no padding to leak.</li>
<li><strong>Nonces that never repeat:</strong> a counter kept carefully, or a mode that survives a repeat (AES-GCM-SIV, RFC 8452).</li>
<li><strong>Hardware AES:</strong> most processors since about 2010 have AES instructions (AES-NI on Intel and AMD), which are fast and take the same time whatever the key. Without them, constant-time bitsliced code.</li>
<li><strong>Keys of 256 bits</strong> for data that must stay secret against a future quantum computer.</li>
<li><strong>Standard libraries,</strong> not home-made code: almost every break above is in the use of AES, not in AES.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>AES from your browser (the Web Crypto interface); nothing is sent anywhere. The browser has no ECB mode, but ECB of one block is CBC with an IV of zeros, which is how this page makes it.</p>
<div class="ex"><h4>1. Reading ECB without the key</h4>
<p>Orders are sent with AES in ECB mode, one 16-byte block per order. Yesterday’s message became public. Read today’s: enter the numbers of its six orders, using the numbers of yesterday’s list, for example 1 3 3 2 5 4.</p>
<div id="ab-epuzzle" class="small"></div>
<p><label>Orders <input id="ab-eans" type="text" size="20" placeholder="six numbers"></label> <button id="ab-echeck" type="button">Check</button> <button id="ab-enew" type="button">New messages</button></p>
<p id="ab-eout" class="small" aria-live="polite"></p>
</div>
<div class="ex"><h4>2. A keystream used twice</h4>
<p>Two messages were encrypted with AES-CTR under the same key and the same nonce. The first was published later. Recover the second.</p>
<div id="ab-rpuzzle" class="small"></div>
<p><label>Message 2 <input id="ab-rans" type="text" size="60"></label> <button id="ab-rcheck" type="button">Check</button> <button id="ab-rnew" type="button">New messages</button></p>
<p id="ab-rout" class="small" aria-live="polite"></p>
<details><summary>Hint: in a terminal with Python</summary><div id="ab-rhint"></div></details>
</div>
<div class="ex"><h4>3. A key with only t unknown bits</h4>
<p>A careless program made AES-128 keys with only t random bits. Given one block of plaintext and its ciphertext, find the key by trying them all. Each extra bit doubles the work; the browser searches up to 20 bits.</p>
<p><label>t <select id="ab-ksize">{opts}</select></label> <button id="ab-knew" type="button">New key</button></p>
<div id="ab-kpuzzle" class="small"></div>
<p><label>Key <input id="ab-kkey" type="text" size="36" placeholder="32 hex digits"></label> <button id="ab-kcheck" type="button">Check</button> <button id="ab-ksolve" type="button">Solve it for me</button></p>
<p id="ab-kout" class="small" aria-live="polite"></p>
<details><summary>Hint: in a terminal with openssl</summary><div id="ab-khint"></div></details>
</div>
<p>On an ordinary computer the browser tries a few hundred thousand keys a second, and 20 bits takes a few seconds. At the same speed 56 bits would take thousands of years, which is why Deep Crack was special hardware, and 128 bits is out of reach of any machine.</p>

<h2 id="onchain">On chain</h2>
<p>PrimeChain uses no AES on chain: everything on chain is public, and what needs protection is signed, not encrypted. Its hashes are SHA3-256, with a domain label first. There are no puzzles of this kind on chain yet; the on-chain puzzles with prizes are discrete logarithms, <a href="puzzles.html#ladder">in numbers mod p</a> and <a href="puzzles-ec.html#onchain">on elliptic curves</a>.</p>

<h3>Sources</h3>
<ul>
<li>C. E. Shannon, “Communication theory of secrecy systems”, Bell System Technical Journal 28, 1949.</li>
<li>J. Daemen and V. Rijmen, <em>The Design of Rijndael: AES, the Advanced Encryption Standard</em>, Springer, 2002.</li>
<li>NIST, FIPS 197: Advanced Encryption Standard (AES), 2001. <a href="https://csrc.nist.gov/pubs/fips/197/final">FIPS 197</a></li>
<li>NIST, SP 800-38A: Recommendation for block cipher modes of operation, 2001; SP 800-38D: Galois/Counter Mode (GCM) and GMAC, 2007.</li>
<li>Electronic Frontier Foundation, <em>Cracking DES: Secrets of Encryption Research, Wiretap Politics and Chip Design</em>, O’Reilly, 1998.</li>
<li>S. Vaudenay, “Security flaws induced by CBC padding: applications to SSL, IPSEC, WTLS…”, EUROCRYPT 2002.</li>
<li>A. Joux, “Authentication failures in NIST version of GCM”, comment to NIST, 2006. H. Böck, A. Zauner, S. Devlin, J. Somorovsky and P. Jovanovic, “Nonce-disrespecting adversaries: practical forgery attacks on GCM in TLS”, USENIX WOOT 2016.</li>
<li>D. J. Bernstein, “Cache-timing attacks on AES”, 2005.</li>
<li>A. Bogdanov, D. Khovratovich and C. Rechberger, “Biclique cryptanalysis of the full AES”, ASIACRYPT 2011.</li>
<li>K. Bhargavan and G. Leurent, “On the practical (in-)security of 64-bit block ciphers” (Sweet32), ACM CCS 2016.</li>
<li>L. Grover, “A fast quantum mechanical algorithm for database search”, STOC 1996.</li>
</ul>
</div>

<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-aes.js"></script>
'''

s = page("Block ciphers and AES", "Block ciphers and AES: how the rounds work, why the mode matters, how ECB and repeated nonces leak, and practice in the browser.",
         sidebar("puzzles-aes.html"), article)
open(SITE + "/puzzles-aes.html", "w").write(s)
print("wrote", len(s), "bytes")
