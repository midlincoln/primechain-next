"""Shared parts of the puzzle pages: the learning path on the left and the page frame."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SITE = ROOT + "/site"

# (group, [(key, title, page or None)]); a page makes the topic live.
PATH = [
    ("Foundations", [("modp", "Numbers mod p and groups", "puzzles.html#setting")]),
    ("Public keys from groups", [
        ("dh", "Discrete logarithm and Diffie–Hellman", "puzzles.html#dlog"),
        ("schnorr", "ElGamal and Schnorr signatures", "puzzles-schnorr.html"),
        ("ec", "Elliptic curves: ECDH, ECDSA, EdDSA", "puzzles-ec.html"),
        ("pairing", "Pairings and BLS signatures", "puzzles-pairing.html"),
    ]),
    ("Public keys from factoring", [("rsa", "RSA and factoring", "puzzles-rsa.html")]),
    ("Hashes and secret keys", [
        ("hash", "Hash functions and commitments", "puzzles-hash.html"),
        ("aes", "Block ciphers and AES", "puzzles-aes.html"),
    ]),
    ("Codes", [
        ("rs", "Reed–Solomon codes", "puzzles-rs.html"),
        ("mceliece", "Code-based encryption: McEliece", "puzzles-mceliece.html"),
    ]),
    ("After quantum computers", [
        ("lattice", "Lattices: ML-KEM, ML-DSA", "puzzles-lattice.html"),
        ("hashsig", "Hash-based signatures", "puzzles-hashsig.html"),
        ("isogeny", "Isogenies: CSIDH", "puzzles-isogeny.html"),
    ]),
    ("Proofs", [("zk", "Zero knowledge: SNARKs and STARKs", "puzzles-zk.html")]),
]


def sidebar(here, subs=None):
    """The learning path; `here` is the page's file name, `subs` maps a topic key to extra HTML under it."""
    subs = subs or {}
    out = ['<aside class="path">', "<h3>Learning path</h3>"]
    for group, items in PATH:
        out.append(f"<h4>{group}</h4>")
        out.append("<ol>")
        for key, title, page in items:
            sub = subs.get(key, "")
            if page is None:
                out.append(f'<li>{title} <span class="soon">coming</span></li>')
                continue
            href = page[len(here):] if page.startswith(here + "#") else page
            out.append(f'<li class="live"><a href="{href}">{title}</a>{sub}</li>')
        out.append("</ol>")
    out.append("</aside>")
    return "\n".join(out) + "\n"


def page(title, description, side, article):
    """Wraps a sidebar and an article in the site template (noindex while the pages are drafts)."""
    t = open(SITE + "/_template.html").read()
    s = t.replace("PAGE TITLE · PrimeChain Labs", title + " · PrimeChain Labs")
    s = s.replace("ONE SENTENCE", description)
    s = s.replace('<link rel="stylesheet" href="style.css">', '<link rel="stylesheet" href="style.css">\n<meta name="robots" content="noindex">')
    start = s.index("<main>")
    end = s.index("</main>") + len("</main>")
    return s[:start] + '<main class="withside">\n' + side + article + "</main>" + s[end:]
