"""lamport-ots: post-quantum hash-based signatures in pure Python (stdlib only).

Three schemes, increasing in power:
  1. Lamport one-time signatures (OTS) over SHA-256.
  2. Winternitz one-time signatures (WOTS, w=16) with checksum.
  3. XMSS-lite: a Merkle tree over Lamport keypairs -> one stateful
     many-time scheme. The Merkle root is the public key; a JSON state
     file tracks the next leaf index and refuses to reuse one.

EDUCATIONAL ONLY. Hash-based signatures are post-quantum because their
security rests only on hash preimage resistance, but this code is not
audited. For production use NIST-standardised SLH-DSA (SPHINCS+) or XMSS.
"""

import hashlib
import hmac
import json
import os
import secrets

H = hashlib.sha256
HLEN = 32  # SHA-256 output length in bytes


def _digest(msg: bytes) -> bytes:
    return H(msg).digest()


# ---------------------------------------------------------------- Lamport OTS
# Private key: 256 pairs of random 32-byte secrets.
# Public key:  the SHA-256 hash of every secret.
# Signature:   for each bit of SHA-256(message), reveal one secret of the pair.

def lamport_keygen():
    sk = [[secrets.token_bytes(HLEN) for _ in range(2)] for _ in range(256)]
    pk = [[H(x).digest() for x in pair] for pair in sk]
    return sk, pk


def _bits(digest: bytes):
    for byte in digest:
        for i in range(7, -1, -1):
            yield (byte >> i) & 1


def lamport_sign(sk, msg: bytes):
    return [sk[i][b] for i, b in enumerate(_bits(_digest(msg)))]


def lamport_verify(pk, msg: bytes, sig) -> bool:
    if len(sig) != 256:
        return False
    return all(hmac.compare_digest(H(sig[i]).digest(), pk[i][b])
               for i, b in enumerate(_bits(_digest(msg))))


# ------------------------------------------------------------------- WOTS
# w = 16: each chain handles one 4-bit digit of the message digest.
# 32-byte digest -> 64 digits. Checksum C = sum(15 - d_i), encoded in
# 3 more base-16 digits (max C = 64*15 = 960 < 16**3), so 67 chains total.
# Signing walks each chain forward d_i steps; verification walks the
# remaining 15 - d_i steps and compares against the public key.

W = 16
WOTS_LEN = 67  # 64 message digits + 3 checksum digits


def _chain(x: bytes, steps: int) -> bytes:
    for _ in range(steps):
        x = H(x).digest()
    return x


def _wots_digits(msg: bytes):
    d = _digest(msg)
    digits = []
    for byte in d:
        digits += [byte >> 4, byte & 0xF]
    checksum = sum(15 - x for x in digits)
    digits += [(checksum >> 8) & 0xF, (checksum >> 4) & 0xF, checksum & 0xF]
    return digits


def wots_keygen():
    sk = [secrets.token_bytes(HLEN) for _ in range(WOTS_LEN)]
    pk = [_chain(x, W - 1) for x in sk]
    return sk, pk


def wots_sign(sk, msg: bytes):
    return [_chain(sk[i], d) for i, d in enumerate(_wots_digits(msg))]


def wots_verify(pk, msg: bytes, sig) -> bool:
    if len(sig) != WOTS_LEN:
        return False
    return all(hmac.compare_digest(_chain(sig[i], W - 1 - d), pk[i])
               for i, d in enumerate(_wots_digits(msg)))


# --------------------------------------------------------------- XMSS-lite
# A Merkle tree of N = 2**height Lamport keypairs. Leaf i's hash is the
# hash of its (flattened) Lamport public key. The tree root is the single
# public key for the whole scheme. A signature is the leaf index, the
# Lamport signature, the leaf's Lamport public key, and the authentication
# path (sibling hashes from leaf to root).
#
# The tree follows RFC 9162: leaves are hashed with a 0x00 domain prefix
# and inner nodes with 0x01, so an inner node can never pass as a leaf;
# and a tree over n leaves splits at the largest power of 2 less than n
# (no duplicate-last padding). For n = 2**height this is exactly the
# usual balanced pairwise tree.
#
# STATEFUL: each leaf may sign exactly once. The next index lives in a
# JSON state file and is advanced (and saved) before a signature is
# returned, so a crash cannot hand the same leaf out twice.

def _leaf_hash(pk) -> bytes:
    h = H(b"\x00")
    for pair in pk:
        h.update(pair[0])
        h.update(pair[1])
    return h.digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return H(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """Largest power of 2 strictly less than n (n > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


def _tree_root(leaves) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = _split(len(leaves))
    return _node_hash(_tree_root(leaves[:k]), _tree_root(leaves[k:]))


def _tree_path(leaves, index: int):
    """Authentication path for leaves[index], ordered leaf-to-root."""
    if len(leaves) == 1:
        return []
    k = _split(len(leaves))
    if index < k:
        return _tree_path(leaves[:k], index) + [_tree_root(leaves[k:])]
    return _tree_path(leaves[k:], index - k) + [_tree_root(leaves[:k])]


def _tree_root_from_path(leaf: bytes, index: int, count: int, path) -> bytes:
    """Recompute the root of a `count`-leaf tree from a leaf + auth path."""
    if count == 1:
        return leaf
    k = _split(count)
    if index < k:
        return _node_hash(_tree_root_from_path(leaf, index, k, path[:-1]),
                          path[-1])
    return _node_hash(path[-1],
                      _tree_root_from_path(leaf, index - k, count - k,
                                           path[:-1]))


class XMSS:
    def __init__(self, height: int = 4):
        self.height = height
        self.n = 1 << height
        self._sks, self._pks = [], []
        leaves = []
        for _ in range(self.n):
            sk, pk = lamport_keygen()
            self._sks.append(sk)
            self._pks.append(pk)
            leaves.append(_leaf_hash(pk))
        self._leaves = leaves
        self.root = _tree_root(leaves)
        self.next_index = 0

    def _auth_path(self, index: int):
        return _tree_path(self._leaves, index)

    def sign(self, msg: bytes, state_path: str = None) -> dict:
        if state_path:
            self._load_state(state_path)
        if self.next_index >= self.n:
            raise RuntimeError("XMSS key exhausted: all one-time keys used")
        i = self.next_index
        self.next_index += 1
        if state_path:
            self._save_state(state_path)  # persist BEFORE returning the sig
        return {
            "index": i,
            "ots_sig": lamport_sign(self._sks[i], msg),
            "ots_pk": self._pks[i],
            "auth_path": self._auth_path(i),
        }

    def _save_state(self, path: str):
        # durable BEFORE the signature is released
        _write_json_durable(path, {"next_index": self.next_index,
                                   "root": self.root.hex()})

    def _load_state(self, path: str):
        try:
            with open(path) as f:
                state = json.load(f)
        except FileNotFoundError:
            return
        if not hmac.compare_digest(state["root"], self.root.hex()):
            raise ValueError("state file belongs to a different XMSS key")
        # Never move the counter backwards: a state file restored from an
        # older backup must not hand out a leaf this key already used.
        self.next_index = max(self.next_index, state["next_index"])


def _write_json_durable(path: str, obj) -> None:
    """Write JSON atomically: temp file, fsync, rename over the target.
    A crash leaves either the old file or the new one, never half of one."""
    tmp = f"{path}.tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def _is_hashes(xs, n: int) -> bool:
    return (isinstance(xs, list) and len(xs) == n
            and all(isinstance(x, bytes) and len(x) == HLEN for x in xs))


def xmss_verify(root: bytes, msg: bytes, sig: dict) -> bool:
    # Verifiers see attacker-controlled input: check every shape first and
    # answer False, never raise, on anything malformed.
    try:
        pk, path, index = sig["ots_pk"], sig["auth_path"], sig["index"]
        if not (isinstance(pk, list) and len(pk) == 256
                and all(_is_hashes(pair, 2) for pair in pk)):
            return False
        if not (_is_hashes(sig["ots_sig"], 256)
                and isinstance(path, list) and len(path) <= 32
                and _is_hashes(path, len(path))
                and isinstance(index, int) and not isinstance(index, bool)):
            return False
    except (KeyError, TypeError):
        return False
    if not lamport_verify(pk, msg, sig["ots_sig"]):
        return False
    count = 1 << len(path)  # XMSS trees are power-of-2
    if not 0 <= index < count:
        return False
    node = _tree_root_from_path(_leaf_hash(pk), index, count, path)
    return hmac.compare_digest(node, root)


# --------------------------------------------------------------------- CLI
# Keys and signatures are stored as JSON with bytes hex-encoded.
#   python3 lamport_ots.py keygen  [--scheme lamport|xmss] [--height 4]
#   python3 lamport_ots.py sign    <message-or-file>   (uses key.json)
#   python3 lamport_ots.py verify  <message-or-file>   (uses key.pub.json + sig.json)
# "sign"/"verify" read the message from a file if the argument is an
# existing path, otherwise they treat the argument itself as the message.

def _hexify(obj):
    if isinstance(obj, bytes):
        return obj.hex()
    if isinstance(obj, list):
        return [_hexify(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _hexify(v) for k, v in obj.items()}
    return obj


def _unhexify(obj):
    if isinstance(obj, str):
        return bytes.fromhex(obj)
    if isinstance(obj, list):
        return [_unhexify(x) for x in obj]
    if isinstance(obj, dict):
        return {k: _unhexify(v) for k, v in obj.items()}
    return obj


def _read_msg(arg: str) -> bytes:
    if os.path.isfile(arg):
        with open(arg, "rb") as f:
            return f.read()
    return arg.encode()


def _xmss_to_json(x: "XMSS") -> dict:
    return {"height": x.height, "sks": _hexify(x._sks), "pks": _hexify(x._pks),
            "next_index": x.next_index}


def _xmss_from_json(d: dict) -> "XMSS":
    x = XMSS.__new__(XMSS)
    x.height = d["height"]
    x.n = 1 << x.height
    x._sks = _unhexify(d["sks"])
    x._pks = _unhexify(d["pks"])
    x._leaves = [_leaf_hash(pk) for pk in x._pks]
    x.root = _tree_root(x._leaves)
    x.next_index = d["next_index"]
    return x


def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(prog="lamport_ots",
                                description="Hash-based post-quantum signatures (educational).")
    sub = p.add_subparsers(dest="cmd", required=True)

    kg = sub.add_parser("keygen", help="generate a keypair into key.json / key.pub.json")
    kg.add_argument("--scheme", choices=["lamport", "xmss"], default="lamport")
    kg.add_argument("--height", type=int, default=4, help="XMSS tree height (2**height keys)")

    for name in ("sign", "verify"):
        sp = sub.add_parser(name)
        sp.add_argument("message", help="message text, or path to a file to sign/verify")

    a = p.parse_args(argv)

    if a.cmd == "keygen":
        if a.scheme == "lamport":
            sk, pk = lamport_keygen()
            secret, public = {"scheme": "lamport", "sk": _hexify(sk)}, \
                             {"scheme": "lamport", "pk": _hexify(pk)}
        else:
            x = XMSS(a.height)
            secret = {"scheme": "xmss", "xmss": _xmss_to_json(x)}
            public = {"scheme": "xmss", "root": x.root.hex()}
        with open("key.json", "w") as f:
            json.dump(secret, f)
        with open("key.pub.json", "w") as f:
            json.dump(public, f)
        print(f"{a.scheme} keypair written to key.json (secret!) and key.pub.json")
        return 0

    msg = _read_msg(a.message)

    if a.cmd == "sign":
        with open("key.json") as f:
            secret = json.load(f)
        if secret["scheme"] == "lamport":
            # One-time means one time: refuse a second signature, and mark
            # the key used on disk BEFORE the first signature is released.
            if secret.get("used"):
                print("REFUSED: this Lamport key has already signed a message. "
                      "Signing a second one would let anyone forge signatures. "
                      "Run keygen for a new key.")
                return 1
            secret["used"] = True
            _write_json_durable("key.json", secret)
            sig = {"scheme": "lamport",
                   "sig": _hexify(lamport_sign(_unhexify(secret["sk"]), msg))}
        else:
            x = _xmss_from_json(secret["xmss"])
            s = x.sign(msg, state_path="xmss-state.json")
            secret["xmss"] = _xmss_to_json(x)
            _write_json_durable("key.json", secret)
            sig = {"scheme": "xmss", "index": s["index"],
                   "ots_sig": _hexify(s["ots_sig"]), "ots_pk": _hexify(s["ots_pk"]),
                   "auth_path": _hexify(s["auth_path"])}
        with open("sig.json", "w") as f:
            json.dump(sig, f)
        print("signature written to sig.json")
        return 0

    # verify
    with open("key.pub.json") as f:
        public = json.load(f)
    with open("sig.json") as f:
        sig = json.load(f)
    if public["scheme"] != sig["scheme"]:
        print("INVALID: key and signature schemes differ")
        return 1
    if sig["scheme"] == "lamport":
        ok = lamport_verify(_unhexify(public["pk"]), msg, _unhexify(sig["sig"]))
    else:
        s = {"index": sig["index"], "ots_sig": _unhexify(sig["ots_sig"]),
             "ots_pk": _unhexify(sig["ots_pk"]), "auth_path": _unhexify(sig["auth_path"])}
        ok = xmss_verify(bytes.fromhex(public["root"]), msg, s)
    print("VALID" if ok else "INVALID")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

