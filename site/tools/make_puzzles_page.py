#!/usr/bin/env python3
"""Builds site/puzzles.html: a learning path (left) and the discrete log topic with its live puzzles.

Usage: make_puzzles_page.py PUZZLES.json EARLIER.json
PUZZLES.json is the output of `primechain-next-wallet puzzles --json` (or the published puzzles.json); it gives
the values built into the page, which the page then refreshes from /puzzles.json once a minute. EARLIER.json is
the same from the testnet where the puzzles solved before a reset were won (they stay on the page as they were).
"""
import hashlib
import html
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SITE = ROOT + "/site"
DOCS = ROOT + "/docs/puzzles"

t = open(SITE + "/_template.html").read()
data = json.load(open(sys.argv[1]))
earlier = json.load(open(sys.argv[2]))

# Puzzle numbers, IDs, explanation files and notes; the rest comes from the chain. A reset reopens the open
# puzzles under new IDs with new targets; the solved ones keep their ID from the testnet they were won on.
EARLIER_NET = "testnet 5"
CORRECTION = '<p class="ex"><strong>Correction.</strong> The text above says rho or baby-step giant-step take minutes to hours, and that is true for those generic methods, but it misses index calculus, which works in any prime field: PARI/GP\'s <code>znlog</code> finds x in about 0.3 s. So at 64 bits every puzzle mod p is easy, safe prime or not. (The text stays as it is, since its hash is on chain.) Thanks to the solver for pointing this out.</p>\n'
META = [
    (1, "c67f95ba1cf4599b4be10faf9ddc66c4241bba31081f2c3812bd18159147136b", "dl-01-smooth.txt", "smooth group order", ""),
    (2, "d4830b30d1435d6ca70c05bb3d333cb8f320416776d60369f64e0c6dfff2463c", "dl-02-safe.txt", "safe prime", CORRECTION),
    (3, "9dc3ac0fcd77fc624f8b45d3edfb3a63a001a8c8ee8bbc6fbf1ed95a52c02d9b", "dl-03-safe96.txt", "safe prime", ""),
    (4, "b36bd4bf60ad66383fccd0a8a2fd6f84f7a1ca91e348b74c56e6b88e031081d2", "dl-04-safe128.txt", "safe prime", ""),
    (5, "367866cd2b6983d56d4619e21ceb02468ac5b81be0b7b211cfa9b8cd278c8321", "dl-05-safe160.txt", "safe prime", ""),
    (6, "51581462bc04d4b4598b65252b3422e60e7dc45aae18af01f57347d6f742af26", "dl-06-safe192.txt", "safe prime", ""),
    (7, "adc690c534791250381b0cb7cefff70a71eb46b3da1fc5415c3e9a27631fb17f", "dl-07-safe256.txt", "safe prime", ""),
]
byid = {z["id"]: z for z in data["puzzles"]}
EARLIER = {}  # puzzles solved on the earlier testnet: shown as they ended there
for z in earlier["puzzles"]:
    if z["id"] not in byid and z["status"] == "solved" and z["check"] == "discrete-log":
        byid[z["id"]] = z
        EARLIER[z["id"]] = True
for n, pid, fname, _, _ in META:
    text = open(DOCS + "/" + fname, "rb").read()
    if pid not in byid:
        sys.exit(f"puzzle {n} ({pid[:8]}) is not in {sys.argv[1]}")
    if hashlib.sha3_256(text).hexdigest() != byid[pid]["explanation"]:
        sys.exit(f"puzzle {n}: {fname} does not match the hash on chain")
nopen = sum(1 for z in data["puzzles"] if z["status"] == "open" and z["check"] == "discrete-log")


def summary(puzzles):
    """The line on every chain puzzle: open by kind, prizes waiting, solved."""
    op = [z for z in puzzles if z["status"] == "open"]
    dl = sum(1 for z in op if z["check"] == "discrete-log")
    ec = sum(1 for z in op if z["check"] == "ec-discrete-log")
    waiting = sum(float(z["vault"]) for z in op)
    solved = sum(1 for z in puzzles if z["status"] == "solved")
    return (f"<strong>{len(op)} puzzles open on chain</strong> ({dl} discrete log, {ec} elliptic curve), "
            f"{waiting:.0f} P in open prizes; {solved} solved of {len(puzzles)}.")


all_line = summary(data["puzzles"])

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pages_common import sidebar  # noqa: E402

side = sidebar("puzzles.html", {"dh": '\n  <span class="sub"><a href="#ladder">Puzzles 1–7</a> · <span id="pz-side">' + str(nopen) + ' open</span></span>'})


def status_text(z):
    if z["id"] in EARLIER:
        return f"<strong>solved on {EARLIER_NET}</strong>: opened at block {z['opened']}, won at block {z['settled']}"
    if z["status"] == "solved":
        return f"<strong>solved</strong>: opened at block {z['opened']}, won at block {z['settled']}"
    if z["status"] == "open":
        return f"<strong>open</strong> since block {z['opened']}"
    return f"<strong>{html.escape(z['status'])}</strong> (opened at block {z['opened']})"


def puzzle(n, pid, fname, note):
    z = byid[pid]
    text = open(DOCS + "/" + fname).read()
    winner = f"<code>{z['winner']}</code>" if z.get("winner") else "none yet"
    answer = f"x = <code>{z['answer']}</code>" if z.get("answer") else "not revealed yet"
    return f'''<h3 id="puzzle-{n}">Puzzle {n}</h3>
<table>
<tr><td>Puzzle ID</td><td><code>{pid}</code></td></tr>
<tr><td>p</td><td><code class="num">{z['p']}</code> ({z['bits']} bits)</td></tr>
<tr><td>g</td><td><code>{z['g']}</code></td></tr>
<tr><td>h</td><td><code class="num">{z['h']}</code></td></tr>
<tr><td>Prize</td><td>{z['prize'].rstrip('0').rstrip('.')} P (test coins); deposit {z['deposit'].rstrip('0').rstrip('.')} P; reveal window {z['reveal_window']} blocks</td></tr>
<tr><td>Status</td><td data-pz="{pid}" data-f="status">{status_text(z)}</td></tr>
<tr><td>Winner</td><td data-pz="{pid}" data-f="winner">{winner}</td></tr>
<tr><td>Answer</td><td data-pz="{pid}" data-f="answer">{answer}</td></tr>
</table>
<details><summary>The puzzle text (its SHA3-256 is on chain)</summary>
<pre>{html.escape(text)}</pre>
<p class="small">SHA3-256: <code>{z['explanation']}</code></p></details>
{note}'''


def ladder():
    rows = []
    for n, pid, _, kind, _ in META:
        z = byid[pid]
        winner = f"<code>{z['winner'][:14]}…</code>" if z.get("winner") else "none yet"
        rows.append(f'<tr><td><a href="#puzzle-{n}">{n}</a></td><td>{z["bits"]} bits, {kind}</td>'
                    f'<td>{z["prize"].rstrip("0").rstrip(".")} P</td>'
                    f'<td data-pz="{pid}" data-f="short">{z["status"] + (" (" + EARLIER_NET + ")" if pid in EARLIER else "")}</td><td data-pz="{pid}" data-f="who">{winner}</td></tr>')
    return """
<h3 id="ladder">All puzzles</h3>
<p>Puzzles 3 to 7 are a ladder: the same problem with p growing from 96 to 256 bits, so each rung shows how the work grows. Measured with PARI/GP's <code>znlog</code> on one core: 64 bits 0.4 s, 80 bits 2 s, 96 bits 11 s, 112 bits 52 s, about 4.5 times more for every 16 bits.</p>
<p>Testnet 6 (25 December 2026) reopened the puzzles still open on testnet 5, with the same prizes and texts but new targets h, so they have new puzzle IDs. Puzzles 1 to 4 were solved on testnet 5 and stay here as they ended.</p>
<div style="overflow-x: auto"><table class="ladder">
<tr><th>Puzzle</th><th>Size</th><th>Prize</th><th>Status</th><th>Winner</th></tr>
""" + "\n".join(rows) + "\n</table></div>\n"


def tools():
    opts = "".join(f'<option value="{pid}">Puzzle {n} ({byid[pid]["bits"]} bits)</option>' for n, pid, _, _, _ in META if pid not in EARLIER)
    return f"""
<h3 id="tools">Check an answer, look up an address</h3>
<p>Both run in your browser; nothing is sent anywhere.</p>
<div class="ex"><h4>Is x a solution?</h4>
<p><label>Puzzle <select id="ck-pz">{opts}</select></label></p>
<p><label>x <input id="ck-x" type="text" inputmode="numeric" size="40" placeholder="a whole number"></label> <button id="ck-go" type="button">Check</button></p>
<p id="ck-out" class="small" aria-live="polite"></p>
<p class="small">The page computes g<sup>x</sup> mod p and compares it with h. If x is correct and the puzzle is open, it shows the commands to claim the prize with the wallet (<a href="wallet-linux.html">install it first</a>).</p>
</div>
<div class="ex"><h4>What has an address solved?</h4>
<p><label>Address <input id="ad-a" type="text" size="50" placeholder="pcpq1_… or pchy2_…"></label> <button id="ad-go" type="button">Look up</button></p>
<div id="ad-out" class="small" aria-live="polite"></div>
</div>
"""


powers = [pow(5, x, 23) for x in range(1, 23)]
row1 = "".join(f"<td>{x}</td>" for x in range(1, 23))
row2 = "".join(f"<td>{v}</td>" for v in powers)

article = '''<div class="article">
<h1>Puzzles</h1>
<p class="lead">Cryptography problems set by the chain itself. The validators open each one by a vote, the prize is paid from the Fed fund, and the first person to solve it takes the prize. These are tasks of the protocol, not a private challenge: nobody knows the answers in advance, including us. The topics on the left go from the basics upwards; each topic explains the method and how it breaks. Two of them, discrete logarithms and elliptic curves, have puzzles with prizes; the others have exercises that run in the browser.</p>


<div class="new"><h3>Latest</h3>
<p id="pz-all">''' + all_line + '''</p>
<p id="pz-live" class="small">Built in at block ''' + str(data['height']) + '''; live data loads when the page opens.</p>
<p>Discrete log puzzles 1 to 7 are <a href="#ladder">on this page</a>; curve puzzles 1 to 5 are on <a href="puzzles-ec.html#onchain">the elliptic curves page</a>.</p>
<p><a href="#ladder">The puzzles</a> · <a href="#tools">Check an answer or look up an address</a> · <a href="wallet-linux.html">Install the wallet</a> · <a href="#claim">How claiming works</a>. The theory comes first; skip to the puzzles if you know it.</p></div>

<h2 id="dlog">Discrete logarithm and Diffie–Hellman</h2>

<h3 id="setting">The setting: numbers mod p</h3>
<p>Fix a prime p and work with the numbers 1, 2, …, p − 1, multiplying and then taking the remainder after division by p. These p − 1 numbers form a <em>group</em>: the product of two of them is again one of them, and every number has an inverse. For some numbers g, the powers g, g², g³, … run through <em>all</em> p − 1 numbers before coming back to 1. Such a g is called a <em>generator</em>.</p>
<p>Example with p = 23 and g = 5:</p>
<div style="overflow-x: auto"><table>
<tr><td>x</td>''' + row1 + '''</tr>
<tr><td>5<sup>x</sup> mod 23</td>''' + row2 + '''</tr>
</table></div>
<p>Every number from 1 to 22 appears exactly once, so 5 generates the group. The group has p − 1 = 22 elements; this number, the <em>order</em> of the group, will matter a lot below.</p>

<h3>The problem</h3>
<p>Going forward is easy: computing g<sup>x</sup> mod p takes about 2·log₂ x multiplications by repeated squaring, even for numbers with thousands of digits. Going back is the <strong>discrete logarithm problem</strong>: given p, g and h, find x with g<sup>x</sup> ≡ h (mod p). In the table, 5<sup>x</sup> ≡ 8 gives x = 6, but only because the table is short. For a prime of 2048 bits no method known today finds x in any reasonable time.</p>

<h3>Alice, Bob and Eve: the Diffie–Hellman exchange</h3>
<p>Alice and Bob want a shared secret, but every message between them is read by Eve. They agree in public on p = 23 and g = 5.</p>
<ol>
<li>Alice picks a secret a = 6 and sends A = 5<sup>6</sup> mod 23 = <strong>8</strong>.</li>
<li>Bob picks a secret b = 15 and sends B = 5<sup>15</sup> mod 23 = <strong>19</strong>.</li>
<li>Alice computes B<sup>a</sup> = 19<sup>6</sup> mod 23 = <strong>2</strong>. Bob computes A<sup>b</sup> = 8<sup>15</sup> mod 23 = <strong>2</strong>.</li>
</ol>
<p>Both get 5<sup>ab</sup> mod 23 = 2, the shared secret. Eve sees 23, 5, 8 and 19. To get the secret she needs a or b, which is a discrete logarithm. This is the exchange Whitfield Diffie and Martin Hellman published in 1976, the start of public-key cryptography. Versions of it secure most web, SSH and messaging connections today, now mostly over elliptic curves (a later topic).</p>

<h3>What exactly is the secret?</h3>
<p>The shared secret is the number s = g<sup>ab</sup> mod p, always one of 1, 2, …, p − 1 (never 0, because p is prime). Neither Alice nor Bob chooses it: Alice chooses only a, Bob only b, and s comes out of both choices together. Alice gets it as B<sup>a</sup> = (g<sup>b</sup>)<sup>a</sup> and Bob as A<sup>b</sup> = (g<sup>a</sup>)<sup>b</sup>; both equal g<sup>ab</sup> because exponents multiply in either order. If both choose their secret at random and p is large, nobody else can guess s, and neither of them can steer it. It is not perfectly even, though: when g is a generator, s is a square mod p three times out of four, because ab is even whenever a or b is. That is one more reason to hash it, as below.</p>
<p>Only the two of them know s, as long as Eve cannot solve the discrete logarithm. She sees p, g, A and B; to get s she needs a or b, that is, x with 5<sup>x</sup> ≡ 8 (mod 23). Strictly, what she needs is g<sup>ab</sup> from g<sup>a</sup> and g<sup>b</sup> (the <em>Diffie–Hellman problem</em>), but no faster way is known than finding the discrete logarithm.</p>
<p>In practice s is not used as it is: it goes through a hash function to make a key of fixed length (for example 256 bits for AES), and that key encrypts the conversation.</p>

<h3>When Eve can change messages: Mallory in the middle</h3>
<p>All of this assumes Eve only listens. An attacker who can also change messages, usually called Mallory, picks her own secret m = 3 and sends M = 5<sup>3</sup> mod 23 = <strong>10</strong> to both sides in place of A and B.</p>
<ol>
<li>Alice thinks 10 came from Bob and computes 10<sup>6</sup> mod 23 = <strong>6</strong>. Mallory computes A<sup>m</sup> = 8<sup>3</sup> mod 23 = 6 as well.</li>
<li>Bob thinks 10 came from Alice and computes 10<sup>15</sup> mod 23 = <strong>5</strong>. Mallory computes B<sup>m</sup> = 19<sup>3</sup> mod 23 = 5 as well.</li>
</ol>
<p>Alice and Bob each share a secret with Mallory, not with each other, and neither notices. Mallory decrypts what Alice sends, reads it, encrypts it again for Bob, and back. The fix is for Alice and Bob to <em>sign</em> A and B with keys the other already knows (signatures are a later topic on the path). This is why real protocols such as TLS and SSH always pair Diffie–Hellman with signatures or certificates.</p>

<div class="ex"><h4>Try it</h4>
<p>Public values p = 29, g = 2. Alice's secret is a = 5, Bob's is b = 12. What do they send, and what is the shared secret?</p>
<details><summary>Answer</summary><p>A = 2<sup>5</sup> mod 29 = 3, B = 2<sup>12</sup> mod 29 = 7, secret 7<sup>5</sup> mod 29 = 3<sup>12</sup> mod 29 = 16.</p></details>
</div>

<h3>How it breaks</h3>
<p>Let n be the order of g (for a generator, n = p − 1).</p>
<ul>
<li><strong>Brute force:</strong> try x = 0, 1, 2, … About n steps. Useless once n is large.</li>
<li><strong>Baby-step giant-step</strong> (Shanks, 1971): write x = i·m + j with m ≈ √n. Store g<sup>j</sup> for every j (the baby steps), then step through h·g<sup>−im</sup> (the giant steps) until one matches. About √n steps and √n memory.</li>
<li><strong>Pollard's rho</strong> (Pollard, 1978): a random walk in the group that runs into itself after about √n steps, and the collision gives x. Same time as baby-step giant-step, almost no memory. For a 63-bit n that is a few billion steps.</li>
<li><strong>Pohlig–Hellman</strong> (1978): if n splits into small primes, solve the problem modulo each prime separately and join the pieces with the Chinese remainder theorem. The cost is set by the <em>largest</em> prime factor of n, not by n.</li>
<li><strong>Index calculus and the number field sieve:</strong> methods special to numbers mod p, much faster than any of the above. A 64-bit p falls in well under a second, whatever the group order: PARI/GP's <code>znlog</code> solves puzzle 2 in about 0.3 s. They are why real systems use p of 2048 bits or more, while a 256-bit elliptic curve, where no such method is known, gives similar security.</li>
<li><strong>A quantum computer</strong> running Shor's algorithm (1994) would find discrete logarithms quickly at any size. This is why the path on the left ends with methods believed to resist quantum computers.</li>
</ul>

<div class="ex"><h4>Worked example: Pohlig–Hellman</h4>
<p>Find x with 3<sup>x</sup> ≡ 22 (mod 31). Here 3 is a generator and n = 30 = 2 · 3 · 5.</p>
<p>For each prime q, raise both sides to the power 30/q. This lands in a small group of q elements, where x mod q is easy to find by trying:</p>
<ul>
<li>q = 2: 3<sup>15</sup> = 30 and 22<sup>15</sup> = 30, so 30<sup>k</sup> = 30 gives x ≡ 1 (mod 2).</li>
<li>q = 3: 3<sup>10</sup> = 25 and 22<sup>10</sup> = 5, and 25² = 5, so x ≡ 2 (mod 3).</li>
<li>q = 5: 3<sup>6</sup> = 16 and 22<sup>6</sup> = 8, and 16² = 8, so x ≡ 2 (mod 5).</li>
</ul>
<p>The only x below 30 with these three remainders is <strong>17</strong>, and indeed 3<sup>17</sup> ≡ 22 (mod 31). Three tiny searches replaced one search over 30 values. For <a href="#puzzle-1">puzzle 1</a> the same idea works with the 15 prime factors of p − 1, the largest of them 47.</p>
<details><summary>Try one yourself: 3<sup>x</sup> ≡ 13 (mod 31)</summary><p>x = 11 (x ≡ 1 mod 2, 2 mod 3, 1 mod 5).</p></details>
</div>

<h3>How real systems defend</h3>
<ul>
<li><strong>Large p:</strong> 2048 bits at least for numbers mod p. Standard groups are published in RFC 3526 and RFC 7919.</li>
<li><strong>An order with a large prime factor:</strong> a safe prime (p − 1 = 2q with q prime) or a subgroup of large prime order. This stops Pohlig–Hellman; <a href="#puzzle-2">puzzle 2</a> shows that at 64 bits even this is not enough.</li>
<li><strong>Checking what you receive:</strong> a value that lies in a small subgroup can leak bits of your secret.</li>
<li><strong>No shared weak groups:</strong> in 2015 the Logjam paper showed that one long precomputation for a common 512-bit prime broke every connection that used it, and that the same was likely within reach of a nation for common 1024-bit primes.</li>
</ul>

<h3>Sources</h3>
<ul>
<li>W. Diffie and M. Hellman, “New directions in cryptography”, IEEE Transactions on Information Theory 22(6), 1976. <a href="https://ee.stanford.edu/~hellman/publications/24.pdf">PDF</a></li>
<li>S. Pohlig and M. Hellman, “An improved algorithm for computing logarithms over GF(p) and its cryptographic significance”, IEEE Transactions on Information Theory 24(1), 1978. <a href="https://doi.org/10.1109/TIT.1978.1055817">DOI</a></li>
<li>J. M. Pollard, “Monte Carlo methods for index computation (mod p)”, Mathematics of Computation 32, 1978.</li>
<li>P. Shor, “Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer”, 1994. <a href="https://arxiv.org/abs/quant-ph/9508027">arXiv</a></li>
<li>A. Menezes, P. van Oorschot and S. Vanstone, <em>Handbook of Applied Cryptography</em>, chapter 3 (free online). <a href="https://cacr.uwaterloo.ca/hac/about/chap3.pdf">PDF</a></li>
<li>D. Boneh and V. Shoup, <em>A Graduate Course in Applied Cryptography</em> (free online). <a href="https://toc.cryptobook.us/">Book</a></li>
<li>D. Adrian et al., “Imperfect forward secrecy: how Diffie–Hellman fails in practice” (Logjam), 2015. <a href="https://weakdh.org/">weakdh.org</a></li>
<li>RFC 3526 and RFC 7919: standard Diffie–Hellman groups. <a href="https://www.rfc-editor.org/rfc/rfc3526">RFC 3526</a>, <a href="https://www.rfc-editor.org/rfc/rfc7919">RFC 7919</a></li>
</ul>

<h2 id="puzzles">The puzzles</h2>

<h3 id="claim">How a puzzle works</h3>
<ul>
<li><strong>Opening:</strong> a validator vote states the problem (here a prime p, with a certificate that g generates the group) and the prize. The chain sets h from the block hash when the puzzle opens, so nobody knows the answer in advance. <span class="tag built">built</span></li>
<li><strong>Prize:</strong> moved from the Fed fund into a vault for the puzzle that has no key; only the puzzle rules move it. If the puzzle is closed unsolved, the prize goes back to the Fed fund.</li>
<li><strong>Claiming:</strong> a solver first sends a hidden commitment to the answer, with a small deposit, and reveals the answer at least one block later. Someone who copies a revealed answer is too late: the earliest valid commitment wins. Every valid revealer gets the deposit back.</li>
<li><strong>Wallet:</strong> <a href="wallet-linux.html">Get started on Linux</a> installs the wallet and the miner step by step. Then paste your answer into the <a href="#tools">checker</a>: if it is correct, the page gives the commands to claim the prize. Testnet coins have no value.</li>
</ul>
''' + ladder() + tools() + "".join(puzzle(n, pid, fname, note) for n, pid, fname, _, note in META) + '''
<h2>Next</h2>
<p>The other topics on the path have their own pages. Curve puzzles with prizes are on <a href="puzzles-ec.html#onchain">the elliptic curves page</a>, where index calculus does not help. The remaining topics are lessons with exercises in the browser and no prizes.</p>
</div>

<script>
var PZ_BUILT = ''' + json.dumps(data, separators=(",", ":")).replace("</", "<\\/") + ''';
var PZ_NUM = ''' + json.dumps({pid: n for n, pid, _, _, _ in META}) + ''';
var PZ_EARLIER = ''' + json.dumps({"network": EARLIER_NET, "puzzles": [byid[i] for i in EARLIER]}, separators=(",", ":")) + ''';
</script>
<script src="copy.js"></script>
<script src="puzzles.js"></script>
'''


s = t.replace("PAGE TITLE · PrimeChain Labs", "Puzzles · PrimeChain Labs")
s = s.replace("ONE SENTENCE", "Learn cryptography by breaking it: puzzles set by the PrimeChain Next protocol, with prizes paid from the Fed fund.")
s = s.replace('<a href="puzzles.html">Puzzles</a>', '<a class="here" href="puzzles.html">Puzzles</a>')
start = s.index("<main>")
end = s.index("</main>") + len("</main>")
s = s[:start] + '<main class="withside">\n' + side + article + "</main>" + s[end:]
open(SITE + "/puzzles.html", "w").write(s)
print("wrote", len(s), "bytes;", nopen, "open")
