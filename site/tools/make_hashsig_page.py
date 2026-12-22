#!/usr/bin/env python3
"""Builds site/puzzles-hashsig.html: hash-based signatures (Lamport, Winternitz, Merkle trees, SLH-DSA), with practice in the browser."""
import hashlib
import html
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402


def h(text):  # the toy hash of the worked examples: SHA-256 of the text, cut to its first 8 hex digits
    return hashlib.sha256(text.encode()).hexdigest()[:8]


def digest4(m):  # a 4-bit digest: the first hex digit of SHA-256(m), as bits
    return f"{int(hashlib.sha256(m.encode()).hexdigest()[0], 16):04b}"


def hn(x, n):
    for _ in range(n):
        x = h(x)
    return x


# --- Lamport with a 4-bit digest ---
SK = [[h(f"Alice secret {i} {b}") for b in (0, 1)] for i in range(1, 5)]
PK = [[h(s) for s in row] for row in SK]
M1, M2 = "Pay Bob 4 P", "Pay Carol 7 P"
D1, D2 = digest4(M1), digest4(M2)
assert (D1, D2) == ("0110", "0011")
SIG1 = [SK[i][int(D1[i])] for i in range(4)]
assert all(h(SIG1[i]) == PK[i][int(D1[i])] for i in range(4))
COVERED = {d for d in (f"{v:04b}" for v in range(16)) if all(d[i] in (D1[i], D2[i]) for i in range(4))}
assert COVERED == {"0010", "0011", "0110", "0111"}
M3 = next(m for m in (f"Pay Mallory {a} P" for a in range(100, 10000, 100)) if digest4(m) in COVERED - {D1, D2})
D3 = digest4(M3)
assert (M3, D3) == ("Pay Mallory 700 P", "0111")
KNOWN = [{D1[i]: SK[i][int(D1[i])], D2[i]: SK[i][int(D2[i])]} for i in range(4)]
SIG3 = [KNOWN[i][D3[i]] for i in range(4)]
assert all(h(SIG3[i]) == PK[i][int(D3[i])] for i in range(4))
# Try it: a forgery on the other covered digest, 0010.
T_D = "0010"
T_SIG = [KNOWN[i][T_D[i]] for i in range(4)]
assert all(h(T_SIG[i]) == PK[i][int(T_D[i])] for i in range(4)) and T_D in COVERED

# --- Winternitz chains, w = 4 (digits 0 to 3) ---
S = h("Alice chain secret")
CH = [hn(S, k) for k in range(4)]
WPK = CH[3]
WD = 1
WSIG = CH[WD]
assert hn(WSIG, 3 - WD) == WPK
WFORGE = h(WSIG)
assert WFORGE == CH[2] and hn(WFORGE, 3 - 2) == WPK
S2 = h("Alice checksum secret")
CH2 = [hn(S2, k) for k in range(4)]
assert hn(CH2[3 - WD], WD) == CH2[3]  # the checksum 3 − d = 2 is signed with H²(s′)

# --- A Merkle tree of four one-time keys ---
LEAF = [h(f"one-time key {i}") for i in range(4)]
N01, N23 = h(LEAF[0] + LEAF[1]), h(LEAF[2] + LEAF[3])
ROOT = h(N01 + N23)
assert h(N01 + h(LEAF[2] + LEAF[3])) == ROOT
# Try it: the path of leaf 1 is (leaf 0, N23).
assert h(h(LEAF[0] + LEAF[1]) + N23) == ROOT


def cmd(text):
    return '<pre class="cmd"><code>' + html.escape(text) + "</code></pre>"


TOY_CMD = "h() { printf '%s' \"$1\" | sha256sum | cut -c1-8; }\nh 'Alice chain secret'\nh " + CH[1]
lam_rows = "".join(f"<tr><td>{i + 1}</td><td><code>{SK[i][0]}</code></td><td><code>{SK[i][1]}</code></td><td><code>{PK[i][0]}</code></td><td><code>{PK[i][1]}</code></td></tr>" for i in range(4))
chain_row = " → ".join(f"<code>{c}</code>" for c in CH)
chain2_row = " → ".join(f"<code>{c}</code>" for c in CH2)


def bits_sig(d, sig):
    return ", ".join(f"bit {i + 1} is {d[i]}: <code>{sig[i]}</code>" for i in range(4))


article = f'''<div class="article">
<h1>Hash-based signatures</h1>
<p class="lead">A signature can be built from a hash function alone, with no number theory at all. Its security then rests on one thing: that the hash cannot be run backwards. A quantum computer does not change that much, so hash-based signatures are the most conservative post-quantum choice. The price is size, and for some of them a counter that must never go back.</p>

<p><strong>Draft for review:</strong> this page is not linked from the menu yet.</p>

<div class="new"><h3>On this page</h3>
<p><a href="#lamport">Lamport: one key, one signature</a> · <a href="#wots">Winternitz chains</a> · <a href="#merkle">Many keys under one root</a> · <a href="#sphincs">Without a counter: SLH-DSA</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<p>The examples below use a toy hash, written h: SHA-256 of the text, cut to its first 8 hex digits. Real schemes use the whole hash. You can follow every step in a terminal:</p>
{cmd(TOY_CMD)}

<h2 id="lamport">Lamport: one key, one signature</h2>
<p>Leslie Lamport’s scheme (1979) signs a digest of n bits. The secret key is 2n random values, a pair for each bit. The public key is the hash of each of them. To sign, reveal one value of each pair: the first if the digest bit is 0, the second if it is 1. Anyone hashes the revealed values and compares them with the public key. Forging needs a value whose hash is in the public key and was not revealed: a preimage of the hash.</p>
<div class="ex"><h4>Worked example</h4>
<p>A digest of 4 bits: the first hex digit of SHA-256 of the message. Alice’s key:</p>
<div style="overflow-x: auto"><table class="ladder"><tr><th>Bit</th><th>Secret for 0</th><th>Secret for 1</th><th>Public for 0</th><th>Public for 1</th></tr>{lam_rows}</table></div>
<p>She signs “{M1}”, whose digest is <strong>{D1}</strong>. The signature: {bits_sig(D1, SIG1)}. Anyone hashes each value and finds it in the right column of the public key.</p>
<p>Now she makes a mistake and signs a second message, “{M2}”, digest <strong>{D2}</strong>, with the same key. Bits 2 and 4 differ between the two digests, so both secrets of those pairs are now public. Any digest with 0 in bit 1 and 1 in bit 3 can be signed by anyone: {", ".join(sorted(COVERED))}. Mallory tries messages until “{M3}” gives <strong>{D3}</strong>, and signs it: {bits_sig(D3, SIG3)}. It passes the check.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Mallory wants to sign another message, with digest {T_D}. Which values does the signature contain?</p>
<details><summary>Answer</summary><p>{bits_sig(T_D, T_SIG)}. Each was revealed in one of Alice’s two signatures.</p></details>
</div>
<p>So a Lamport key signs once. For a 256-bit digest the public key is 512 hashes (16 KB) and the signature 256 values (8 KB).</p>

<h2 id="wots">Winternitz chains</h2>
<p>Winternitz’s idea, published by Merkle (1979), signs several bits with one value. Write the digest in digits of base w. For each digit, the secret is a value s, and the public key is s hashed w − 1 times. To sign the digit d, reveal s hashed d times. The verifier hashes it w − 1 − d more times and must reach the public key.</p>
<div class="ex"><h4>Worked example</h4>
<p>w = 4, so digits 0 to 3 and a chain of three hashes. s = h(“Alice chain secret”), and the chain is</p>
<p class="small">{chain_row}</p>
<p>The last value, <code>{WPK}</code>, is the public key. To sign the digit {WD}, Alice reveals h(s) = <code>{WSIG}</code>. The verifier hashes it twice more and reaches the public key.</p>
<p>The weakness: anyone can hash forward. h(<code>{WSIG}</code>) = <code>{WFORGE}</code> is a valid signature on the digit 2. So Winternitz adds a <em>checksum</em>: the sum of (w − 1 − d) over all digits, signed with chains of its own. Raising a digit lowers the checksum, and lowering means going backwards along a chain. Here the checksum is 3 − 1 = 2, signed with a second chain</p>
<p class="small">{chain2_row}</p>
<p>by revealing <code>{CH2[2]}</code>. A forgery on the digit 2 would need the checksum 1, that is <code>{CH2[1]}</code>, which is one step back: a preimage of SHA-256.</p>
</div>
<p>With w = 16 and SHA-256, a signature has 67 values (64 digits and 3 for the checksum): 2,144 bytes instead of Lamport’s 8 KB. The modern version, WOTS+ (Hülsing, 2013), puts a different random mask into each hash so that weaker assumptions about the hash suffice.</p>

<h2 id="merkle">Many keys under one root</h2>
<p>A one-time key is not much use alone. Ralph Merkle’s answer (1979) is to make many one-time keys, put the hash of each at the leaves of a <a href="puzzles-hash.html#uses">Merkle tree</a>, and publish only the root. A signature is then a one-time signature, the one-time public key, and the <em>authentication path</em>: the sibling hashes from the leaf up to the root.</p>
<div class="ex"><h4>Worked example</h4>
<p>Four one-time keys with hashes <code>{LEAF[0]}</code>, <code>{LEAF[1]}</code>, <code>{LEAF[2]}</code>, <code>{LEAF[3]}</code> (here h of “one-time key 0” to “one-time key 3”). Each parent is h of its two children written one after the other:</p>
<ul>
<li>N01 = h(leaf 0 ∥ leaf 1) = <code>{N01}</code>, N23 = h(leaf 2 ∥ leaf 3) = <code>{N23}</code>;</li>
<li>the root, the public key, is h(N01 ∥ N23) = <strong><code>{ROOT}</code></strong>.</li>
</ul>
<p>A signature with key 2 carries leaf 3 and N01. The verifier computes h(leaf 2 ∥ leaf 3) = <code>{N23}</code>, then h(N01 ∥ that) and gets the root.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Which two hashes does a signature with key 1 carry, and what does the verifier compute?</p>
<details><summary>Answer</summary><p>Leaf 0 and N23. The verifier computes h(leaf 0 ∥ leaf 1) = <code>{N01}</code>, which is N01, then h(N01 ∥ N23) = <code>{ROOT}</code>, the root. Leaf 1 is on the right at the bottom, so its sibling goes first.</p></details>
</div>
<p>A tree of height 10 gives 1024 signatures, with 10 hashes in each path. These are the standardized schemes <strong>XMSS</strong> (Buchmann, Dahmen and Hülsing, 2011; RFC 8391) and <strong>LMS</strong> (Leighton and Micali; RFC 8554), both approved by NIST in SP 800-208 (2020). Their signatures are about 2.5 KB. They are <em>stateful</em>: the signer must remember which leaves are used, and never use one twice.</p>

<h2 id="sphincs">Without a counter: SLH-DSA</h2>
<p>SPHINCS (Bernstein and others, 2015) and its successor SPHINCS+ (2019) remove the state. They use a very large tree of trees, a <em>hypertree</em>, with a “few-time” signature scheme at the bottom, and pick the leaf from a hash of the message. There are so many leaves that two messages landing on the same one does no harm. NIST standardized SPHINCS+ as <strong>SLH-DSA</strong> in FIPS 205 (2024), next to ML-DSA (FIPS 204).</p>
<table class="ladder">
<tr><th>Scheme</th><th>Public key</th><th>Signature</th><th>Rests on</th></tr>
<tr><td>Ed448</td><td>57 bytes</td><td>114 bytes</td><td>discrete logarithm (broken by a quantum computer)</td></tr>
<tr><td>ML-DSA-65</td><td>1,952 bytes</td><td>3,309 bytes</td><td>lattice problems</td></tr>
<tr><td>XMSS, LMS (stateful)</td><td>about 60 bytes</td><td>about 2.5 KB</td><td>the hash only</td></tr>
<tr><td>SLH-DSA (stateless)</td><td>32 to 64 bytes</td><td>7,856 to 49,856 bytes</td><td>the hash only</td></tr>
</table>
<p>SLH-DSA signatures are big and slow to make, but nothing else in it can fail: if SHA-256 or SHAKE holds, the signatures hold. That makes it a good backstop in case lattice schemes are ever broken.</p>

<h2 id="breaks">How it breaks</h2>
<ul>
<li><strong>Reusing a one-time key.</strong> Two Lamport or Winternitz signatures with one key let anyone forge; the practice below does it. For XMSS and LMS this is the state problem: a signer restored from a backup, a copied virtual machine, or two servers sharing a key can use a leaf again without knowing it.</li>
<li><strong>Winternitz without the checksum:</strong> anyone can raise a digit by hashing forward.</li>
<li><strong>Running out of leaves:</strong> a stateful key signs a fixed number of times, then must be replaced.</li>
<li><strong>A broken hash:</strong> everything rests on it. A one-time key falls if preimages of the hash can be found; a scheme that signs a hash of the message also falls if collisions can be found, which rules out MD5 and SHA-1.</li>
<li><strong>Faults:</strong> a computing fault while signing with SPHINCS can make one of its inner one-time keys sign two different values, which is enough to forge (Castelnovi, Martinelli and Prest, 2018). Careful signers compute such parts twice and compare.</li>
<li><strong>A quantum computer</strong> only speeds up the search for a preimage with Grover’s algorithm, from 2<sup>n</sup> to about 2<sup>n/2</sup> steps. The parameters already allow for it.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Stateless SLH-DSA</strong> wherever keeping a counter is hard.</li>
<li><strong>For XMSS and LMS, the counter is saved before the signature is released,</strong> and keys are not copied. SP 800-208 asks for these schemes to be run in hardware modules for this reason. They suit firmware signing, where one well-guarded machine signs rarely.</li>
<li><strong>The checksum</strong> in every Winternitz signature.</li>
<li><strong>Randomized and keyed hashing</strong> (WOTS+, a per-signature random value in SLH-DSA), so that collisions in the hash are not enough to forge.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>These use the full SHA-256 from your browser; nothing is sent anywhere.</p>
<div class="ex"><h4>1. A Lamport key used twice</h4>
<p>Alice’s Lamport key signs a 16-bit digest: the first 4 hex digits of SHA-256 of the message. She signed two messages with it. Forge her signature on a message that starts with “Pay Mallory ”. You need a message whose digest takes, at every bit, a value that one of her signatures revealed.</p>
<div id="hb-lpuzzle" class="small"></div>
<p><label>Message <input id="hb-lm" type="text" size="30" placeholder="Pay Mallory …"></label></p>
<p><label>Signature <input id="hb-ls" type="text" size="60" placeholder="16 values, separated by spaces"></label></p>
<p><button id="hb-lcheck" type="button">Check</button> <button id="hb-lsolve" type="button">Find one for me</button> <button id="hb-lnew" type="button">New key</button></p>
<p id="hb-lout" class="small" aria-live="polite"></p>
<details><summary>Hint: in a terminal with Python</summary><div id="hb-lhint"></div></details>
</div>
<div class="ex"><h4>2. A Winternitz chain without a checksum</h4>
<p>One Winternitz digit with w = 16: the public key is s hashed 15 times, and the signature on the digit d is s hashed d times. Here a hash step is SHA-256 of the 64 hex digits of the previous value. Alice signed one digit, with no checksum. Forge her signature on a larger digit.</p>
<div id="hb-wpuzzle" class="small"></div>
<p><label>Signature <input id="hb-ws" type="text" size="66" placeholder="64 hex digits"></label> <button id="hb-wcheck" type="button">Check</button> <button id="hb-wnew" type="button">New key</button></p>
<p id="hb-wout" class="small" aria-live="polite"></p>
<details><summary>Hint: in a terminal</summary><div id="hb-whint"></div></details>
</div>
<div class="ex"><h4>3. Climbing a Merkle tree</h4>
<p>Eight one-time keys under one root, as in XMSS with a tree of height 3. A signature gives the index of its leaf, the leaf, and three sibling hashes. A parent is SHA-256 of the two children’s hex digits written one after the other, left child first. Compute the root, the public key the verifier would compare with.</p>
<div id="hb-mpuzzle" class="small"></div>
<p><label>Root <input id="hb-mr" type="text" size="66" placeholder="64 hex digits"></label> <button id="hb-mcheck" type="button">Check</button> <button id="hb-msolve" type="button">Show me</button> <button id="hb-mnew" type="button">New tree</button></p>
<div id="hb-mout" class="small" aria-live="polite"></div>
<details><summary>Hint: in a terminal</summary><div id="hb-mhint"></div></details>
</div>

<h2 id="onchain">On chain</h2>
<p>PrimeChain uses no hash-based signatures. Its hybrid addresses (pchy2_) sign with ML-DSA-65 together with Ed448, and its hashes are SHA3-256 with a domain label first; puzzle claims use a <a href="puzzles-hash.html#onchain">SHA3-256 commitment</a>. There are no puzzles of this kind on chain yet; the on-chain puzzles with prizes are discrete logarithms, <a href="puzzles.html#ladder">in numbers mod p</a> and <a href="puzzles-ec.html#onchain">on elliptic curves</a>.</p>

<h3>Sources</h3>
<ul>
<li>L. Lamport, “Constructing digital signatures from a one way function”, SRI International technical report CSL-98, 1979.</li>
<li>R. Merkle, “A certified digital signature”, CRYPTO 1989 (written 1979); it also describes Winternitz’s improvement.</li>
<li>A. Hülsing, “W-OTS+: shorter signatures for hash-based signature schemes”, AFRICACRYPT 2013.</li>
<li>J. Buchmann, E. Dahmen and A. Hülsing, “XMSS: a practical forward secure signature scheme based on minimal security assumptions”, PQCrypto 2011.</li>
<li>A. Hülsing, D. Butin, S. Gazdag, J. Rijneveld and A. Mohaisen, RFC 8391: XMSS: eXtended Merkle Signature Scheme, 2018. <a href="https://www.rfc-editor.org/rfc/rfc8391">RFC 8391</a></li>
<li>D. McGrew, M. Curcio and S. Fluhrer, RFC 8554: Leighton–Micali hash-based signatures, 2019. <a href="https://www.rfc-editor.org/rfc/rfc8554">RFC 8554</a></li>
<li>NIST, SP 800-208: Recommendation for stateful hash-based signature schemes, 2020.</li>
<li>D. J. Bernstein, D. Hopwood, A. Hülsing, T. Lange, R. Niederhagen, L. Papachristodoulou, M. Schneider, P. Schwabe and Z. Wilcox-O’Hearn, “SPHINCS: practical stateless hash-based signatures”, EUROCRYPT 2015.</li>
<li>D. J. Bernstein, A. Hülsing, S. Kölbl, R. Niederhagen, J. Rijneveld and P. Schwabe, “The SPHINCS+ signature framework”, ACM CCS 2019.</li>
<li>NIST, FIPS 205: Stateless hash-based digital signature standard (SLH-DSA), 2024. <a href="https://csrc.nist.gov/pubs/fips/205/final">FIPS 205</a></li>
<li>L. Castelnovi, A. Martinelli and T. Prest, “Grafting trees: a fault attack against the SPHINCS framework”, PQCrypto 2018.</li>
</ul>
</div>

<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-hashsig.js"></script>
'''

s = page("Hash-based signatures", "Hash-based signatures: Lamport keys, Winternitz chains, Merkle trees and SLH-DSA, why a one-time key must sign once, and practice in the browser.",
         sidebar("puzzles-hashsig.html"), article)
open(SITE + "/puzzles-hashsig.html", "w").write(s)
print("wrote", len(s), "bytes")
