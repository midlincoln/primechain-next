#!/usr/bin/env python3
"""Builds site/puzzles-zk.html: zero-knowledge proofs, Schnorr's protocol, 3-colouring, SNARKs and STARKs."""
import itertools
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import SITE, page, sidebar  # noqa: E402

# The worked example, the same group as on the Schnorr page: p = 23, g = 2 of order q = 11, x = 7.
p, q, g, x = 23, 11, 2, 7
assert pow(g, q, p) == 1 and g != 1
h = pow(g, x, p)
assert h == 13

# One round: k = 3, challenge c = 4.
k, c = 3, 4
R = pow(g, k, p)
s = (k + c * x) % q
assert (R, s) == (8, 9) and pow(g, s, p) == R * pow(h, c, p) % p == 6 and pow(h, c, p) == 18

# Soundness: the same R answered for a second challenge c2 = 9 gives x.
c2 = 9
s2 = (k + c2 * x) % q
assert s2 == 0 and (c - c2) % q == 6 and pow(6, -1, q) == 2
assert (s - s2) * pow(c - c2, -1, q) % q == x == 18 % q

# Zero knowledge: a simulator picks c = 2 and s = 5 first and solves for R, without x.
mc, ms = 2, 5
mR = pow(g, ms, p) * pow(pow(h, mc, p), -1, p) % p
assert pow(h, mc, p) == 8 and pow(8, -1, p) == 3 and pow(g, ms, p) == 9 and mR == 4
assert pow(g, ms, p) == mR * pow(h, mc, p) % p

# Try it: k = 5, c = 6.
tR, ts = pow(g, 5, p), (5 + 6 * x) % q
assert (tR, ts) == (9, 3) and pow(g, ts, p) == tR * pow(h, 6, p) % p == 8 and pow(h, 6, p) == 6

# The practice group: the same 256-bit group as the Schnorr page (p = 2q + 1, g = 4 of order q).
GROUP = {
    "p": "126722202826238089593165648871202450795692834479359372674058881431348434973047",
    "q": "63361101413119044796582824435601225397846417239679686337029440715674217486523",
    "g": "4",
}
assert int(GROUP["p"]) == 2 * int(GROUP["q"]) + 1 and pow(4, int(GROUP["q"]), int(GROUP["p"])) == 1

# The Petersen graph: outer cycle 0-4, spokes, inner pentagram 5-9; 10 vertices, 15 edges, 3-colourable.
EDGES = [(i, (i + 1) % 5) for i in range(5)] + [(i, i + 5) for i in range(5)] + [(5 + i, 5 + (i + 2) % 5) for i in range(5)]
assert len(EDGES) == 15 and len(set(tuple(sorted(e)) for e in EDGES)) == 15
COLOURINGS = [col for col in itertools.product(range(3), repeat=10) if all(col[a] != col[b] for a, b in EDGES)]
assert len(COLOURINGS) == 120  # 20 colourings up to the 6 ways of naming the colours
COL = list(COLOURINGS[0])
assert not any(all(col[a] != col[b] for a, b in EDGES) for col in itertools.product(range(2), repeat=10))  # not 2-colourable
CHEAT = COL[:]
CHEAT[0] = COL[1]
BAD = [e for e in EDGES if CHEAT[e[0]] == CHEAT[e[1]]]
assert len(BAD) >= 1
GRAPH = {"edges": EDGES, "col": COL}
edge_opts = "".join(f'<option value="{i}"{" selected" if i == 0 else ""}>{a}–{b}</option>' for i, (a, b) in enumerate(EDGES))

# A drawing of the graph (positions only: the colours are the secret).
pos = {}
for i in range(5):
    t = math.pi / 2 - 2 * math.pi * i / 5
    pos[i] = (110 + 90 * math.cos(t), 105 - 90 * math.sin(t))
    pos[i + 5] = (110 + 45 * math.cos(t), 105 - 45 * math.sin(t))
svg = ['<svg viewBox="0 0 220 210" width="220" height="210" role="img" aria-label="The Petersen graph with vertices 0 to 9">']
for a, b in EDGES:
    svg.append(f'<line x1="{pos[a][0]:.1f}" y1="{pos[a][1]:.1f}" x2="{pos[b][0]:.1f}" y2="{pos[b][1]:.1f}" stroke="currentColor" stroke-width="1.5"/>')
for v, (px, py) in pos.items():
    svg.append(f'<circle cx="{px:.1f}" cy="{py:.1f}" r="10" fill="white" stroke="currentColor" stroke-width="1.5"/>'
               f'<text x="{px:.1f}" y="{py + 4:.1f}" text-anchor="middle" font-size="11" fill="black">{v}</text>')
svg.append("</svg>")
SVG = "".join(svg)

article = f'''<div class="article">
<h1>Zero knowledge: SNARKs and STARKs</h1>
<p class="lead">A zero-knowledge proof convinces someone that a statement is true while telling them nothing else: that you know a secret key, without showing it; that a transaction balances, without showing the amounts. The idea is from 1985. Today SNARKs and STARKs prove whole computations with short proofs that anyone can check quickly.</p>


<div class="new"><h3>On this page</h3>
<p><a href="#idea">What zero knowledge means</a> · <a href="#schnorr">Schnorr’s protocol</a> · <a href="#sound">Why a cheater is caught</a> · <a href="#simulator">Why it reveals nothing</a> · <a href="#fs">From conversation to signature</a> · <a href="#colour">Proofs for any statement</a> · <a href="#snark">SNARKs</a> · <a href="#stark">STARKs</a> · <a href="#breaks">How it breaks</a> · <a href="#defend">How real systems defend</a> · <a href="#practice">Practice in your browser</a> · <a href="#onchain">On chain</a></p></div>

<h2 id="idea">What zero knowledge means</h2>
<p>A prover talks to a verifier. Goldwasser, Micali and Rackoff (1985) asked for three things:</p>
<ul>
<li><strong>Completeness:</strong> if the statement is true and the prover honest, the verifier accepts.</li>
<li><strong>Soundness:</strong> if the statement is false, no prover can make the verifier accept, except with a tiny chance.</li>
<li><strong>Zero knowledge:</strong> the verifier learns nothing except that the statement is true. Precisely: everything the verifier sees, it could have produced by itself, without the prover. A program that does this is called a <em>simulator</em>.</li>
</ul>
<p>The trick that makes this possible is interaction with randomness. The verifier asks a question the prover cannot predict, and the prover can answer every possible question only if the statement is true. A <em>proof of knowledge</em> goes one step further: a prover who can answer must actually know a secret (a <em>witness</em>), such as a private key.</p>

<h2 id="schnorr">Schnorr’s protocol</h2>
<p>The setting of <a href="puzzles-schnorr.html">the Schnorr page</a>: a group with generator g of prime order q, a secret x and a public key h = g<sup>x</sup>. The prover shows she knows x in three moves:</p>
<ol>
<li><strong>Commit:</strong> she picks a fresh random k and sends R = g<sup>k</sup>.</li>
<li><strong>Challenge:</strong> the verifier sends a random number c.</li>
<li><strong>Response:</strong> she sends s = k + c·x mod q. The verifier accepts if g<sup>s</sup> = R · h<sup>c</sup>.</li>
</ol>
<p>A three-move protocol of this shape (commit, challenge, response) is called a <em>sigma protocol</em>.</p>
<div class="ex"><h4>Worked example</h4>
<p>p = {p}, g = {g} of order q = {q}, x = {x}, h = 2<sup>7</sup> mod 23 = <strong>{h}</strong>. The prover picks k = {k}: R = 2<sup>3</sup> = <strong>{R}</strong>. The verifier sends c = {c}. The prover answers s = 3 + 4·7 = 31 ≡ <strong>{s}</strong> (mod 11).</p>
<p>Check: g<sup>s</sup> = 2<sup>9</sup> = 512 ≡ 6 (mod 23). R · h<sup>c</sup> = 8 · 13<sup>4</sup> ≡ 8 · 18 = 144 ≡ 6. Accepted.</p>
</div>
<div class="ex"><h4>Try it</h4>
<p>Same key. The prover picks k = 5 and the verifier sends c = 6. What does the prover send, and how does the verifier check it?</p>
<details><summary>Answer</summary><p>R = 2<sup>5</sup> = 32 ≡ {tR}, and s = 5 + 6·7 = 47 ≡ {ts} (mod 11). Check: 2<sup>3</sup> = 8, and {tR} · 13<sup>6</sup> ≡ {tR} · 6 = 54 ≡ 8.</p></details>
</div>

<h2 id="sound">Why a cheater is caught</h2>
<p>Suppose a prover could answer two different challenges c and c′ for the same R. Then s − s′ = (c − c′)·x, so x = (s − s′)/(c − c′) mod q: she knows x after all. So a prover who does not know x can answer at most one challenge per R, and is caught unless she guesses c in advance. With challenges from 0 to q − 1, the chance of that is 1/q.</p>
<div class="ex"><h4>Worked example</h4>
<p>Above, R = 8 was answered with s = 9 for c = 4. If the verifier could rewind the prover and ask c′ = {c2} for the same R, the answer would be s′ = 3 + 9·7 = 66 ≡ {s2}. Then c − c′ = −5 ≡ 6, its inverse mod 11 is 2, and x = (9 − 0) · 2 = 18 ≡ <strong>7</strong>.</p>
</div>
<p>This is exactly the attack on <a href="puzzles-schnorr.html#breaks">a repeated nonce</a> in Schnorr signatures: a repeated k means two answers for one R. It is also how the security proof of Schnorr signatures goes (the forking lemma).</p>
<p>With one-bit challenges (c = 0 or 1) a cheater can prepare for one of them. To be ready for c = 1 she picks k and sends R = g<sup>k</sup> · h<sup>−1</sup>; then s = k passes, since g<sup>k</sup> = R · h. But then she cannot answer c = 0, which needs the discrete logarithm of R. She is caught half the time, and after 40 rounds she gets through with chance 2<sup>−40</sup>. The first practice puzzle below lets you watch this.</p>

<h2 id="simulator">Why it reveals nothing</h2>
<p>A conversation (R, c, s) can be made without x, if c is known in advance: pick s and c at random and set R = g<sup>s</sup> · h<sup>−c</sup>. The check g<sup>s</sup> = R · h<sup>c</sup> holds, and the triple has exactly the same distribution as a real one. So a transcript of a real conversation teaches the verifier nothing it could not have made up, and it convinces nobody else: only the verifier, who chose c after seeing R, has reason to believe it.</p>
<div class="ex"><h4>Worked example</h4>
<p>Without x, choose c = {mc} and s = {ms}. Then h<sup>2</sup> = 169 ≡ 8, whose inverse mod 23 is 3, and R = 2<sup>5</sup> · 3 = 96 ≡ <strong>{mR}</strong>. Check: g<sup>5</sup> ≡ 9, and R · h<sup>2</sup> = 4 · 8 = 32 ≡ 9. A valid conversation, made by someone who does not know x.</p>
</div>
<p>Strictly, for Schnorr’s protocol with large challenges this is proven only for a verifier who picks c honestly at random (<em>honest-verifier</em> zero knowledge). That is all that is needed once the verifier is replaced by a hash, below. With one-bit challenges, repeated, the protocol is zero knowledge against any verifier.</p>

<h2 id="fs">From conversation to signature</h2>
<p>Fiat and Shamir (1986) removed the verifier: the prover computes the challenge herself as a hash, c = H(R, message). She cannot steer c without changing R, so a hash that behaves like a random function plays the honest verifier. The result is a non-interactive proof that anyone can check later; with a message in the hash it is a <em>signature</em>. Schnorr’s protocol becomes the <a href="puzzles-schnorr.html#schnorr">Schnorr signature</a> and EdDSA; a lattice version of the same pattern is <a href="puzzles-lattice.html#mlkem">ML-DSA</a>.</p>

<h2 id="colour">Proofs for any statement</h2>
<p>Goldreich, Micali and Wigderson (1986) showed that every statement whose proof can be checked efficiently (every problem in NP) has a zero-knowledge proof, if commitments exist. Their example is a graph with a colouring in three colours, where the two ends of every edge have different colours. Finding such a colouring is NP-complete, so any NP statement can be turned into one.</p>
<p>One round, for a graph with E edges:</p>
<ol>
<li>The prover shuffles the three colours at random (red, green, blue become, say, blue, red, green) and <a href="puzzles-hash.html#commit">commits</a> to the colour of each vertex with a salted hash: SHA-256 of “salt:colour”.</li>
<li>The verifier picks one edge.</li>
<li>The prover opens the two commitments at its ends. The verifier checks the hashes and that the two colours differ.</li>
</ol>
<p>The verifier sees two different colours, which after the shuffle are just two different random colours: nothing. A prover without a valid colouring has at least one bad edge and is caught with chance at least 1/E per round; after k·E rounds she gets through with chance below e<sup>−k</sup>. The commitments must be binding (the prover cannot change a colour after the challenge) and hiding (the verifier cannot read the colours that stay closed): the salt is what makes them hiding.</p>
<p>The practice uses the Petersen graph, 10 vertices and 15 edges, which can be coloured with three colours but not with two:</p>
<p>{SVG}</p>

<h2 id="snark">SNARKs</h2>
<p>Rounds of 3-colouring are far too long for real statements. A SNARK (succinct non-interactive argument of knowledge) proves that a computation was done correctly with a proof that is short and quick to check, whatever the size of the computation. The statement (“I know a note and a key such that this hash and this signature come out right”) is written as an arithmetic circuit, and the circuit becomes conditions on polynomials. The prover commits to the polynomials, the verifier (or a Fiat–Shamir hash) picks a random point, and the prover shows the conditions hold there; two different polynomials of low degree agree at only a few points, so a random point is a good test.</p>
<p>Groth’s SNARK (2016) has a proof of three elliptic-curve points, under 200 bytes, checked with a few <a href="puzzles-pairing.html">pairings</a>. Its price is a <em>trusted setup</em>: someone must generate the public parameters from a secret random number and then destroy it. Whoever keeps that number (the “toxic waste”) can make false proofs that pass. Zcash, launched in 2016 to make private payments with an earlier SNARK (it moved to Groth’s in 2018), generated its parameters in a ceremony of several people, so that one honest participant was enough. Later systems such as PLONK (2019) need one setup for all circuits instead of one per circuit.</p>
<p>Pairing-based SNARKs rest on discrete logarithms in elliptic-curve groups, so a quantum computer would break their soundness (though not the privacy of past proofs: Groth16 proofs hide the witness even from unlimited computing power).</p>

<h2 id="stark">STARKs</h2>
<p>A STARK (scalable transparent argument of knowledge; Ben-Sasson, Bentov, Horesh and Riabzev, 2018) needs no trusted setup and no number theory beyond arithmetic in a finite field: only a hash function. The prover writes the computation as a table of states, interpolates it with polynomials, evaluates them on a much larger set of points (a <a href="puzzles-rs.html">Reed–Solomon</a> codeword), and commits to all the values with a Merkle tree of hashes. The verifier asks to open a few random positions and checks that the constraints hold there.</p>
<p>The remaining question is whether the committed values really come from a polynomial of low degree. FRI (Fast Reed–Solomon interactive oracle proof of proximity, 2018) answers it by folding: a random combination halves the degree and the domain, again and again, until a constant is left, with spot checks at every step. Fiat–Shamir makes the whole exchange non-interactive.</p>
<p>The result is <em>transparent</em> (all randomness is public) and, since it relies on hashes only, believed to resist quantum computers. The cost is size: tens to hundreds of kilobytes per proof instead of a few hundred bytes. On Ethereum, “rollups” use both SNARKs and STARKs to prove that large batches of transactions were processed correctly.</p>
<p>Short and private are two different things. A SNARK or STARK shows that a computation was done right, but it hides the inputs only if randomness is mixed in for that purpose. Many rollups use the short proofs without hiding anything; private payments need both.</p>

<h2 id="breaks">How it breaks</h2>
<ul>
<li><strong>A weak Fiat–Shamir hash.</strong> If the hash leaves out some of the public values (the statement, the commitments), a prover can choose them after the challenge and prove false statements. Bernhard, Pereira and Warinschi showed this in the Helios voting system (2012); in 2022 Trail of Bits found the same mistake in several proof libraries (“Frozen Heart”).</li>
<li><strong>A leaked or faulty setup.</strong> In 2018 an engineer at the Zcash company found that the parameters of its first proof system published extra values that would have allowed creating coins from nothing. It was fixed in the Sapling upgrade that year and disclosed in 2019.</li>
<li><strong>Under-constrained circuits.</strong> The proof shows that the circuit’s conditions hold, not that the circuit says what its author meant. A missing condition (a value never checked to be a bit, an overflow never ruled out) lets a prover prove false things. It is among the most common bugs that audits find.</li>
<li><strong>Reused randomness.</strong> The k of a sigma protocol, like a <a href="puzzles-schnorr.html#breaks">signature nonce</a>, must never repeat: two answers for one R give the witness away.</li>
<li><strong>Commitments that do not hide.</strong> In the 3-colouring round, an unsalted hash of “red” can be recognised at once; with only three colours, guessing is trivial.</li>
<li><strong>A quantum computer</strong> breaks pairing-based SNARKs, but not hash-based STARKs.</li>
</ul>

<h2 id="defend">How real systems defend</h2>
<ul>
<li><strong>Hash everything:</strong> the statement, the public inputs and every commitment go into each Fiat–Shamir challenge (sometimes called strong Fiat–Shamir).</li>
<li><strong>Ceremonies with many participants</strong> for trusted setups, so that one honest participant suffices; or transparent systems with no setup at all.</li>
<li><strong>Audits and formal checks of circuits,</strong> and tools that search for under-constrained values.</li>
<li><strong>Fresh, or derived, randomness</strong> for every proof, as for signatures.</li>
</ul>

<h2 id="practice">Practice in your browser</h2>
<p>The first two puzzles use the 256-bit group of <a href="puzzles-schnorr.html#practice">the Schnorr page</a> (p = 2q + 1, g = 4), the third SHA-256 commitments. Nothing is sent anywhere.</p>
<p class="small">p = <code class="num">{GROUP["p"]}</code><br>q = <code class="num">{GROUP["q"]}</code><br>g = {GROUP["g"]}</p>
<div class="ex"><h4>1. Be the verifier</h4>
<p>The page plays a prover who claims to know x with h = g<sup>x</sup>. Each round it sends R; you send a one-bit challenge; it answers s, and the page checks g<sup>s</sup> = R·h<sup>c</sup>. An honest prover always passes. A cheater, who does not know x, guesses your challenge in advance and fails when the guess is wrong.</p>
<p><label>Prover <select id="zk-v-mode"><option value="honest" selected>honest (knows x)</option><option value="cheat">cheater (does not know x)</option><option value="secret">one of the two, chosen secretly</option></select></label> <button id="zk-v-new" type="button">New prover</button></p>
<div id="zk-v-key" class="small"></div>
<div id="zk-v-R" class="small"></div>
<p><button id="zk-v-c0" type="button">Send c = 0</button> <button id="zk-v-c1" type="button">Send c = 1</button> <button id="zk-v-auto" type="button">20 random rounds</button> <button id="zk-v-reveal" type="button">Which was it?</button></p>
<div id="zk-v-out" class="small" aria-live="polite"></div>
<p id="zk-v-score" class="small"></p>
<details><summary>Check the last round yourself, in PARI/GP</summary><div id="zk-v-hint"></div></details>
</div>
<div class="ex"><h4>2. Be the prover, then the simulator</h4>
<p><strong>a.</strong> You know x. You sent R = g<sup>k</sup>, and the verifier’s challenge is c. Answer it.</p>
<div id="zk-p-puzzle" class="small"></div>
<p><label>s <input id="zk-p-s" type="text" inputmode="numeric" size="40"></label> <button id="zk-p-check" type="button">Check</button> <button id="zk-p-new" type="button">New round</button></p>
<p id="zk-p-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><div id="zk-p-hint"></div></details>
<p><strong>b.</strong> Now you do not know x, but you are told the challenge before you choose R. Make a conversation (R, c, s) that passes the check.</p>
<div id="zk-m-puzzle" class="small"></div>
<p><label>R <input id="zk-m-R" type="text" inputmode="numeric" size="40"></label></p>
<p><label>s <input id="zk-m-s" type="text" inputmode="numeric" size="40"></label> <button id="zk-m-check" type="button">Check</button> <button id="zk-m-new" type="button">New key</button></p>
<p id="zk-m-out" class="small" aria-live="polite"></p>
<details><summary>Hint: in PARI/GP</summary><p class="small">Pick s first, then solve the check for R.</p><div id="zk-m-hint"></div></details>
</div>
<div class="ex"><h4>3. A round of 3-colouring</h4>
<p>The page knows a 3-colouring of the Petersen graph above. It shuffles the colours and commits to each vertex with SHA-256 of “salt:colour”. Pick an edge; it opens the two ends. A cheating prover has a colouring with a bad edge somewhere.</p>
<p><label>Prover <select id="zk-g-mode"><option value="honest" selected>honest</option><option value="cheat">cheater</option></select></label> <button id="zk-g-new" type="button">New round</button></p>
<div id="zk-g-commit" class="small"></div>
<p><label>Edge <select id="zk-g-edge">{edge_opts}</select></label> <button id="zk-g-open" type="button">Open</button></p>
<div id="zk-g-out" class="small" aria-live="polite"></div>
<details><summary>Check the openings yourself, in a terminal</summary><div id="zk-g-cmd"></div></details>
<p><button id="zk-g-many" type="button">Run 100 rounds</button> (a new shuffle and an edge picked at random each time)</p>
<p id="zk-g-many-out" class="small" aria-live="polite"></p>
</div>

<h2 id="onchain">On chain</h2>
<p>There are no zero-knowledge puzzles on chain yet. Puzzle claims on this chain use a plain <a href="puzzles-hash.html#onchain">commitment</a>: a SHA3-256 hash first, the answer itself later; the answer becomes public once the claim is made. The on-chain puzzles with prizes are discrete logarithms, <a href="puzzles.html#ladder">in numbers mod p</a> and <a href="puzzles-ec.html#onchain">on elliptic curves</a>.</p>
<p>PrimeChain’s planned private cash is designed around a STARK note pool: a payment would prove, without revealing which note it spends, that the note exists and has not been spent. A STARK rests on hashes only, which suits a chain that already signs with ML-DSA against quantum computers. It is not built yet.</p>

<h3>Sources</h3>
<ul>
<li>S. Goldwasser, S. Micali and C. Rackoff, “The knowledge complexity of interactive proof systems”, STOC 1985; SIAM Journal on Computing 18, 1989.</li>
<li>A. Fiat and A. Shamir, “How to prove yourself: practical solutions to identification and signature problems”, CRYPTO 1986.</li>
<li>O. Goldreich, S. Micali and A. Wigderson, “Proofs that yield nothing but their validity or all languages in NP have zero-knowledge proof systems”, Journal of the ACM 38, 1991 (FOCS 1986).</li>
<li>C. P. Schnorr, “Efficient signature generation by smart cards”, Journal of Cryptology 4, 1991 (CRYPTO 1989).</li>
<li>D. Bernhard, O. Pereira and B. Warinschi, “How not to prove yourself: pitfalls of the Fiat–Shamir heuristic and applications to Helios”, ASIACRYPT 2012.</li>
<li>E. Ben-Sasson, A. Chiesa, C. Garman, M. Green, I. Miers, E. Tromer and M. Virza, “Zerocash: decentralized anonymous payments from Bitcoin”, IEEE Symposium on Security and Privacy, 2014.</li>
<li>J. Groth, “On the size of pairing-based non-interactive arguments”, EUROCRYPT 2016.</li>
<li>E. Ben-Sasson, I. Bentov, Y. Horesh and M. Riabzev, “Fast Reed–Solomon interactive oracle proofs of proximity”, ICALP 2018.</li>
<li>E. Ben-Sasson, I. Bentov, Y. Horesh and M. Riabzev, “Scalable, transparent, and post-quantum secure computational integrity”, IACR ePrint 2018/046.</li>
<li>A. Gabizon, Z. Williamson and O. Ciobotaru, “PLONK: permutations over Lagrange-bases for oecumenical noninteractive arguments of knowledge”, IACR ePrint 2019/953.</li>
</ul>
</div>

<script>
var ZK_GROUP = {json.dumps(GROUP, separators=(",", ":"))};
var ZK_GRAPH = {json.dumps(GRAPH, separators=(",", ":"))};
</script>
<script src="copy.js"></script>
<script src="pz-lib.js"></script>
<script src="puzzles-zk.js"></script>
'''

s = page("Zero knowledge: SNARKs and STARKs", "Zero-knowledge proofs: Schnorr's protocol, simulators, Fiat–Shamir, 3-colouring, SNARKs and STARKs, with practice in the browser.",
         sidebar("puzzles-zk.html"), article)
open(SITE + "/puzzles-zk.html", "w").write(s)
print("wrote", len(s), "bytes")
