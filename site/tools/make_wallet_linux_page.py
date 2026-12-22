#!/usr/bin/env python3
"""Builds site/wallet-linux.html: installing the wallet and miner on Linux, step by step, for the puzzles."""
import html
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SITE = ROOT + "/site"
NETWORK = "pcnext-testnet-5"
LIGHT = "137.184.129.231:9339,134.209.215.17:9339"
MINE = "192.81.209.230:9339 137.184.129.231:9339 134.209.215.17:9339"


def cmd(*lines):
    """A block of commands, one per line, with a copy button (copy.js)."""
    return '<pre class="cmd"><code>' + html.escape("\n".join(lines)) + "</code></pre>\n"


steps = []


def step(sid, title, body):
    steps.append((sid, title))
    return f'<h2 id="{sid}">{len(steps)}. {title}</h2>\n{body}'


body = ""
body += step("tools", "Install the tools", """
<p>These steps are for Ubuntu 24.04 (64-bit) and similar systems such as Xubuntu or Debian. You need about 1 GB of free memory, 500 MB of disk, and up to an hour for the build on an old PC.</p>
<p><strong>Paste one block at a time</strong> into a terminal and wait for it to finish. Every command here is a short line, because some terminals and connections break long pasted lines.</p>
""" + cmd("sudo apt update", "sudo apt install -y git cmake g++ libssl-dev libgmp-dev pari-gp"))

body += step("build", "Download and build", """
<p>This downloads the source code from GitHub (with the signature library it needs) and builds only the wallet and the miner.</p>
""" + cmd("cd ~",
          "git clone --recursive https://github.com/midlincoln/primechain-next.git",
          "cd primechain-next",
          "mkdir -p build",
          "cd build",
          "cmake .. -DCMAKE_BUILD_TYPE=Release",
          "nice make -j1 primechain-next-wallet primechain-next-miner") + """
<p>Warnings during the build are normal. It is done when you see <code>Built target primechain-next-miner</code>. If cmake says <em>missing mldsa-native submodule</em>, run <code>git submodule update --init</code> in the <code>primechain-next</code> folder and build again.</p>
<p>Then install the two programs, so they work from any folder:</p>
""" + cmd("sudo install -m 755 primechain-next-wallet primechain-next-miner /usr/local/bin/"))

body += step("key", "Make your key", """
<p>Your key is a file that proves the coins are yours. It is locked with a <strong>passphrase</strong> that you choose.</p>
""" + cmd("primechain-next-wallet keygen --key ~/primechain.key") + """
<ul>
<li>It asks for a passphrase twice. Choose one you will remember.</li>
<li>Then it shows <strong>24 words, once</strong>. Write them on paper. They are the only backup: with them, <code>primechain-next-wallet restore</code> rebuilds the key even if you forget the passphrase. Never type them into a website, a chat or a file.</li>
</ul>
<p>Your address (public, safe to share):</p>
""" + cmd("primechain-next-wallet address --key ~/primechain.key"))

body += step("settings", "Settings: the network, your key, your passphrase", """
<p>The miner runs without you, so it reads the passphrase from a file that only you can read. This command asks for it without showing it on screen:</p>
""" + cmd("read -s -p 'passphrase: ' P") + """
<p>Type the passphrase and press Enter (nothing shows while you type). Then save it, readable only by you:</p>
""" + cmd("printf '%s' \"$P\" > ~/primechain.pass", "unset P", "chmod 600 ~/primechain.pass") + """
<p>Then a settings file, so the wallet commands stay short. These lines write it:</p>
""" + cmd("mkdir -p ~/.primechain-next",
          f"echo 'network = {NETWORK}' > ~/.primechain-next/wallet.conf",
          f"echo 'connect = {LIGHT}' >> ~/.primechain-next/wallet.conf",
          "echo \"key = $HOME/primechain.key\" >> ~/.primechain-next/wallet.conf",
          "echo \"passphrase-file = $HOME/primechain.pass\" >> ~/.primechain-next/wallet.conf") + """
<p>The wallet asks two validators for the puzzles and checks that their answers are the same; your PC does not need to keep a copy of the chain.</p>
""")

body += step("check", "Check the connection", cmd("primechain-next-wallet puzzles") + """
<p>You should see the puzzles and <em>from two validators, the same</em>. If nothing happens for a minute, press Ctrl+C and try again (see <a href="#trouble">if something goes wrong</a>).</p>
""")

body += step("mine", "Mine a little, for the deposit", """
<p>A claim needs a deposit of 0.1 P, returned when the answer is right. You get primes by mining:</p>
""" + cmd("K=\"--key $HOME/primechain.key --passphrase-file $HOME/primechain.pass\"",
          "C=\"--connect " + MINE.replace(" ", " --connect ") + "\"",
          f"primechain-next-miner pipeline-mine --network {NETWORK} $K $C") + """
<ul>
<li>Most lines say <em>refused (… not anchored to the current tip)</em>: another miner was faster. That is normal. Lines with <em>accepted</em> are yours.</li>
<li>Stop it with Ctrl+C. It prints a summary.</li>
</ul>
<p>See what you hold (in a second terminal, or after stopping the miner):</p>
""" + cmd("primechain-next-wallet balance"))

body += step("solve", "Solve a puzzle with PARI/GP", """
<p>First give PARI enough memory, once:</p>
""" + cmd("echo 'parisizemax = 1G' >> ~/.gprc") + """
<p>Take p, g and h of an open puzzle from the <a href="puzzles.html#ladder">puzzles page</a>, start <code>gp -q</code> and type, one line at a time (here with the numbers of puzzle 3, already solved):</p>
""" + cmd("p = 52676312548437366630709814279;",
          "g = Mod(7, p);",
          "h = Mod(2353705584345664246388671415, p);",
          "x = znlog(h, g)") + """
<p>Check it with <code>g^x == h</code> (it prints 1), then leave with <code>\\q</code>. Small puzzles take seconds; larger ones minutes, hours or more.</p>
""")

body += step("claim", "Claim the prize", """
<p>Paste x into the <a href="puzzles.html#tools">answer checker</a>. If it is correct and the puzzle is still open, the page shows the commands to paste here. They look like this:</p>
""" + cmd("Z=9dc3ac0fcd77fc624f8b45d3edfb3a63a001a8c8ee8bbc6fbf1ed95a52c02d9b",
          "X=47230944480757584232377673016",
          "primechain-next-wallet puzzle-solve --puzzle $Z --answer $X") + """
<ul>
<li>The wallet checks the answer, shows the commit with the 0.1 P deposit and asks <code>send? [y/N]</code>: type <code>y</code>.</li>
<li>It sends a hidden commitment first, waits for a block, then reveals the answer. Nobody can copy it on the way: the earliest commitment wins.</li>
<li>At the end it says <em>you won … P</em>, or who was first.</li>
</ul>
""")

body += step("trouble", "If something goes wrong", """
<ul>
<li><strong>Nothing happens for a minute or more:</strong> the connection stalled. Press Ctrl+C, then the Up arrow and Enter to run the same command again. A claim resumes where it stopped.</li>
<li><strong>A command breaks in two when pasted</strong> (<em>command not found</em>, or the program prints its usage): paste one line at a time.</li>
<li><strong><em>the PARI stack overflows</em>:</strong> type <code>break</code>, then <code>default(parisizemax, "1G")</code>, and run <code>znlog</code> again.</li>
<li><strong><em>no main-chain prime holding covers the deposit</em>:</strong> mine a little longer (step <a href="#mine">6</a>).</li>
<li><strong>Updating later:</strong> in <code>~/primechain-next</code> run <code>git pull</code> and <code>git submodule update</code>, then the build and install commands of step 2 again.</li>
</ul>
<p>Testnet coins have no value, and the testnet may be reset at any time.</p>
""")

toc = "<ol class=\"toc\">" + "".join(f'<li><a href="#{s}">{html.escape(t)}</a></li>' for s, t in steps) + "</ol>\n"
article = ('<h1>Get started on Linux</h1>\n'
           '<p class="lead">Install the PrimeChain Next wallet and miner, make a key, mine a little and claim a '
           '<a href="puzzles.html">puzzle</a> prize. Everything happens in a terminal; nothing here asks for your key.</p>\n'
           + toc + body + '<script src="copy.js"></script>\n')

t = open(SITE + "/_template.html").read()
s = t.replace("PAGE TITLE · PrimeChain Labs", "Get started on Linux · PrimeChain Labs")
s = s.replace("ONE SENTENCE", "Install the PrimeChain Next wallet and miner on Linux, make a key, mine and claim a puzzle prize.")
s = s.replace('<link rel="stylesheet" href="style.css">', '<link rel="stylesheet" href="style.css">\n<meta name="robots" content="noindex">')
start = s.index("<main>") + len("<main>\n")
end = s.index("</main>")
s = s[:start] + article + s[end:]
open(SITE + "/wallet-linux.html", "w").write(s)
print("wrote", len(s), "bytes")
