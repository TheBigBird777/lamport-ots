# lamport-ots

Post-quantum hash-based digital signatures, implemented from scratch in
pure Python — standard library only (`hashlib`, `hmac`, `secrets`,
`json`). No dependencies, nothing to install.

It implements three schemes, in increasing order of power:

| Scheme | Keys per keypair | Signature size (approx.) |
|---|---|---|
| **Lamport OTS** | 1 message, ever | 8 KB |
| **Winternitz OTS (WOTS, w=16)** | 1 message, ever | ~2.1 KB |
| **XMSS-lite** (Merkle tree over Lamport) | 2^height messages | ~24 KB + auth path (8 KB Lamport signature + the 16 KB one-time public key it verifies against) |

The command line enforces "one time": after a Lamport key signs once, it
is marked used in `key.json` and a second `sign` is refused.

## Why hash-based signatures are post-quantum

Most signatures in use today (RSA, ECDSA, EdDSA) rest on factoring or
discrete logarithms — both broken outright by a large quantum computer
running Shor's algorithm.

Hash-based signatures rest on **one assumption only: that the hash
function resists preimage attacks** — given a hash output, you cannot
find an input that produces it. Quantum computers get no exponential
win here. Grover's algorithm gives only a quadratic speedup, which
effectively *halves* the security level: SHA-256, with 256-bit classical
preimage resistance, still offers ~128 bits of security against a quantum
attacker. Double the hash size and you are back where you started. That
is why NIST has standardised hash-based schemes (SLH-DSA / SPHINCS+,
and stateful XMSS / LMS) as post-quantum signatures.

## How it works

**Lamport (1979).** The private key is 256 pairs of random secrets; the
public key is the hash of each secret. To sign, hash the message and, for
each bit of the digest, reveal one secret from the corresponding pair.
Anyone can hash the revealed secrets and check them against the public
key. Revealing the *other* secret of any pair would let an attacker sign
a different message — so a Lamport key signs **exactly one message**.

**Winternitz.** Instead of one secret per bit, use hash *chains*: each
private key element is hashed up to 15 times to form the public key.
Each 4-bit digit `d` of the message digest is signed by revealing the
chain element at position `d`. A checksum (itself signed the same way)
stops attackers from only ever moving digits *upward*. Same security,
~4x smaller signatures.

**XMSS-lite.** Generate `2^height` Lamport keypairs, hash each public
key into a leaf of a Merkle tree, and publish the single tree root as
the public key. The tree uses RFC 9162-style domain separation (leaves
hashed with a `0x00` prefix, inner nodes with `0x01`, so a node can
never be passed off as a leaf) and the RFC 9162 split construction for
non-power-of-2 leaf counts instead of duplicate-last padding. A signature carries the one-time signature, that leaf's
public key, and the authentication path of sibling hashes up to the
root. One short public key, many signatures — at the price of **state**:
an index counter that must never go backwards.

## Usage

Library:

```python
from lamport_ots import lamport_keygen, lamport_sign, lamport_verify
from lamport_ots import wots_keygen, wots_sign, wots_verify
from lamport_ots import XMSS, xmss_verify

# Lamport one-time
sk, pk = lamport_keygen()
sig = lamport_sign(sk, b"hello")
assert lamport_verify(pk, b"hello", sig)

# Winternitz one-time
sk, pk = wots_keygen()
sig = wots_sign(sk, b"hello")
assert wots_verify(pk, b"hello", sig)

# XMSS-lite many-time (stateful!)
x = XMSS(height=4)                      # 16 signatures per keypair
sig = x.sign(b"hello", state_path="xmss-state.json")
assert xmss_verify(x.root, b"hello", sig)
```

Command line (writes `key.json`, `key.pub.json`, `sig.json` in the
current directory):

```sh
python3 lamport_ots.py keygen                       # Lamport keypair
python3 lamport_ots.py sign "hello world"           # or: sign path/to/file
python3 lamport_ots.py verify "hello world"         # prints VALID / INVALID

python3 lamport_ots.py keygen --scheme xmss --height 4
python3 lamport_ots.py sign path/to/document.pdf
python3 lamport_ots.py verify path/to/document.pdf
```

Tests:

```sh
python3 test_lamport_ots.py        # plain asserts, no dependencies
python3 -m pytest                  # also works if you have pytest
```

## Honest limits — read this before using it for anything real

- **Educational code.** Written to teach how these schemes work. It is
  **not audited**, not constant-time, and not hardened. Do not protect
  money, identities, or anything else of value with it.
- **One-time means one time.** Signing two different messages with the
  same Lamport or WOTS key destroys its security — an attacker can
  combine the two signatures to forge new ones. This is not a soft
  warning; it is the entire security model.
- **Stateful schemes are dangerous.** XMSS-lite's safety depends on the
  state file never being lost, rolled back, restored from backup, or
  cloned to a second machine that signs independently. If the index is
  ever reused, the scheme breaks. Real deployments have lost exactly
  this way.
- **Use the standards in production.** NIST has standardised
  **SLH-DSA (SPHINCS+)** — stateless, the safe default — and stateful
  **XMSS / LMS** (SP 800-208) for controlled environments. Use a
  maintained implementation of those instead of this.
- **Not interoperable with the standards.** Despite the name, XMSS-lite
  is **not** LMS or XMSS as specified in RFC 8554 / RFC 8391 and NIST
  SP 800-208. Those schemes add per-key identifiers and address-based
  tweaks (the I/q identifiers and tweak inputs fed into every hash)
  that this code deliberately lacks. Keys and signatures here cannot be
  exchanged with a conforming implementation — educational only.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 TheBigBird777.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
