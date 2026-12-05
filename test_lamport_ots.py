"""Tests for lamport_ots. Works under pytest AND as a plain script:
    python3 -m pytest test_lamport_ots.py
    python3 test_lamport_ots.py
"""

import hashlib
import json
import os
import tempfile

from lamport_ots import (XMSS, _tree_path, _tree_root, _tree_root_from_path,
                         _xmss_from_json, _xmss_to_json, lamport_keygen,
                         lamport_sign, lamport_verify, wots_keygen, wots_sign,
                         wots_verify, xmss_verify)

MSG = b"transfer 10 coins to alice"


def test_lamport_roundtrip():
    sk, pk = lamport_keygen()
    assert lamport_verify(pk, MSG, lamport_sign(sk, MSG))


def test_lamport_tampered_message_fails():
    sk, pk = lamport_keygen()
    sig = lamport_sign(sk, MSG)
    assert not lamport_verify(pk, MSG + b"!", sig)


def test_lamport_wrong_key_fails():
    sk, _ = lamport_keygen()
    _, pk2 = lamport_keygen()
    assert not lamport_verify(pk2, MSG, lamport_sign(sk, MSG))


def test_wots_roundtrip():
    sk, pk = wots_keygen()
    assert wots_verify(pk, MSG, wots_sign(sk, MSG))


def test_wots_tampered_message_fails():
    sk, pk = wots_keygen()
    sig = wots_sign(sk, MSG)
    assert not wots_verify(pk, b"transfer 10000 coins to alice", sig)


def test_wots_wrong_key_fails():
    sk, _ = wots_keygen()
    _, pk2 = wots_keygen()
    assert not wots_verify(pk2, MSG, wots_sign(sk, MSG))


def test_xmss_roundtrip_and_auth_path():
    x = XMSS(height=3)  # 8 one-time keys
    sig = x.sign(MSG)
    assert sig["index"] == 0
    assert len(sig["auth_path"]) == 3
    assert xmss_verify(x.root, MSG, sig)


def test_xmss_tampered_message_fails():
    x = XMSS(height=3)
    sig = x.sign(MSG)
    assert not xmss_verify(x.root, MSG + b"!", sig)


def test_xmss_wrong_root_fails():
    x = XMSS(height=3)
    other = XMSS(height=3)
    sig = x.sign(MSG)
    assert not xmss_verify(other.root, MSG, sig)


def test_xmss_state_file_prevents_index_reuse():
    with tempfile.TemporaryDirectory() as d:
        state = os.path.join(d, "state.json")
        x = XMSS(height=2)  # 4 keys
        used = set()
        for _ in range(4):
            sig = x.sign(MSG, state_path=state)
            assert sig["index"] not in used
            used.add(sig["index"])
            assert xmss_verify(x.root, MSG, sig)
        # state file really persisted the counter
        with open(state) as f:
            assert json.load(f)["next_index"] == 4
        # exhausted: a 5th signature must be refused, never a reuse
        try:
            x.sign(MSG, state_path=state)
        except RuntimeError:
            pass
        else:
            raise AssertionError("signing past exhaustion should raise")


def test_wots_advanced_chain_element_fails():
    # The Winternitz forgery the checksum exists to stop: push one message
    # digit's revealed chain value one hash step further along. That claims
    # a larger digit for the same message, so verification must reject it.
    sk, pk = wots_keygen()
    sig = wots_sign(sk, MSG)
    forged = list(sig)
    forged[0] = hashlib.sha256(forged[0]).digest()  # one extra chain step
    assert not wots_verify(pk, MSG, forged)


def test_merkle_non_power_of_two_trees_verify():
    # RFC 9162 split construction: trees over 1,2,3,5,6,7 leaves (splits at
    # 1,2,4,4,4) as well as the power-of-2 case must all verify.
    for count in (1, 2, 3, 5, 6, 7, 8):
        leaves = [hashlib.sha256(b"\x00leaf-%d-%d" % (count, i)).digest()
                  for i in range(count)]
        root = _tree_root(leaves)
        for i in range(count):
            path = _tree_path(leaves, i)
            assert _tree_root_from_path(leaves[i], i, count, path) == root


def test_xmss_state_resume_uses_next_index():
    with tempfile.TemporaryDirectory() as d:
        state = os.path.join(d, "state.json")
        x = XMSS(height=2)
        assert x.sign(MSG, state_path=state)["index"] == 0
        # fresh object carrying the same key material (as the CLI does via
        # key.json), resuming purely from the state file on disk
        y = _xmss_from_json(_xmss_to_json(x))
        sig = y.sign(MSG, state_path=state)
        assert sig["index"] == 1
        assert xmss_verify(y.root, MSG, sig)


def test_xmss_state_rollback_does_not_reuse_leaf():
    # A state file restored from an older backup must not move the counter
    # backwards while the key itself knows later leaves were used.
    with tempfile.TemporaryDirectory() as d:
        state = os.path.join(d, "state.json")
        x = XMSS(height=2)
        x.sign(MSG, state_path=state)
        x.sign(MSG, state_path=state)
        with open(state, "w") as f:  # "restore" the first-ever state file
            json.dump({"next_index": 0, "root": x.root.hex()}, f)
        assert x.sign(MSG, state_path=state)["index"] == 2


def test_xmss_verify_malformed_returns_false():
    x = XMSS(height=2)
    sig = x.sign(MSG)
    assert xmss_verify(x.root, MSG, sig)
    bad_inputs = [
        {**sig, "ots_pk": sig["ots_pk"][:10]},
        {**sig, "ots_sig": sig["ots_sig"][:-1]},
        {**sig, "auth_path": sig["auth_path"] + [b"short"]},
        {**sig, "index": "0"},
        {**sig, "index": True},
        {k: v for k, v in sig.items() if k != "auth_path"},
        {**sig, "ots_pk": None},
    ]
    for bad in bad_inputs:
        assert xmss_verify(x.root, MSG, bad) is False


def test_cli_lamport_refuses_second_signature():
    from lamport_ots import main
    old = os.getcwd()
    with tempfile.TemporaryDirectory() as d:
        os.chdir(d)
        try:
            assert main(["keygen"]) == 0
            assert main(["sign", "pay alice 10"]) == 0
            assert main(["verify", "pay alice 10"]) == 0
            with open("sig.json") as f:
                first = f.read()
            assert main(["sign", "pay mallory 1000"]) == 1  # refused
            with open("sig.json") as f:
                assert f.read() == first  # first signature left untouched
        finally:
            os.chdir(old)


def test_xmss_state_reload_continues_index():
    with tempfile.TemporaryDirectory() as d:
        state = os.path.join(d, "state.json")
        x = XMSS(height=2)
        assert x.sign(MSG, state_path=state)["index"] == 0
        # simulate a restart: fresh object, same state file
        y = XMSS(height=2)
        y.root = x.root  # same key material in a real restart; root guards mixups
        y._load_state(state)
        assert y.next_index == 1


if __name__ == "__main__":
    tests = [(n, f) for n, f in sorted(globals().items())
             if n.startswith("test_") and callable(f)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS {name}")
        except Exception as e:  # noqa: BLE001 - plain-assert runner
            failed += 1
            print(f"FAIL {name}: {e!r}")
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    raise SystemExit(1 if failed else 0)
