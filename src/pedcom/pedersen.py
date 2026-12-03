"""Pedersen commitments in a prime order subgroup with an equality proof.

Commitments are ``g^m * h^r mod p`` over the quadratic residues of a safe prime
field, so ``g`` and ``h`` both generate the same group of prime order ``q`` and
the discrete logarithm between them is unknown.  The equality proof is a
Fiat-Shamir compiled proof of knowledge of a message and two blinding factors
that open two commitments to the same message.
"""

from __future__ import annotations

import hashlib

_P = 2305843009213699919
_Q = 1152921504606849959
_MAX_SEED = 64


def _hash_int(context, seed):
    value = int.from_bytes(hashlib.sha256(context + seed).digest(), "big") % _P
    return value


def _generator(context, seed):
    for counter in range(256):
        candidate = _hash_int(context + bytes([counter]), seed)
        candidate = candidate * candidate % _P
        if candidate not in (0, 1):
            return candidate
    raise ValueError("invalid seed")


def _pow(base, exponent):
    return pow(base, exponent, _P)


def setup(seed):
    """Derive the group and two independent generators from a seed."""
    if not isinstance(seed, (bytes, bytearray)) or not (1 <= len(seed) <= _MAX_SEED):
        raise ValueError("invalid seed")
    seed = bytes(seed)
    group = _generator(b"pedersen-g|", seed)
    hiding = _generator(b"pedersen-h|", seed)
    if group == hiding:
        raise ValueError("invalid seed")
    return {"p": _P, "q": _Q, "g": group, "h": hiding}


def _check_params(params):
    if not isinstance(params, dict):
        raise ValueError("invalid parameters")
    if params.get("p") != _P or params.get("q") != _Q:
        raise ValueError("invalid parameters")
    group = params.get("g")
    hiding = params.get("h")
    if type(group) is not int or type(hiding) is not int:
        raise ValueError("invalid parameters")
    if not (1 < group < _P and 1 < hiding < _P):
        raise ValueError("invalid parameters")
    if group == hiding:
        raise ValueError("invalid parameters")
    if _pow(group, _Q) != 1 or _pow(hiding, _Q) != 1:
        raise ValueError("invalid parameters")
    return params


def _check_scalar(value):
    if type(value) is not int or not (0 <= value < _Q):
        raise ValueError("invalid scalar")
    return value


def _check_group_element(value):
    if type(value) is not int or not (1 <= value < _P):
        raise ValueError("invalid commitment")
    return value


def commit(params, message, blinding):
    """Commit to a message with a blinding factor."""
    _check_params(params)
    message = _check_scalar(message)
    blinding = _check_scalar(blinding)
    return _pow(params["g"], message) * _pow(params["h"], blinding) % _P


def verify_opening(params, commitment, message, blinding):
    """Check that a commitment opens to the claimed message and blinding."""
    _check_params(params)
    commitment = _check_group_element(commitment)
    message = _check_scalar(message)
    blinding = _check_scalar(blinding)
    expected = _pow(params["g"], message) * _pow(params["h"], blinding) % _P
    return expected == commitment


def add_commitments(params, left, right):
    """Homomorphically add two commitments."""
    _check_params(params)
    left = _check_group_element(left)
    right = _check_group_element(right)
    return left * right % _P


def begin_proof(params, first, second):
    """Stage 1: open an equality proof session for two commitments."""
    _check_params(params)
    first = _check_group_element(first)
    second = _check_group_element(second)
    return {
        "phase": "opened",
        "params": params,
        "first": first,
        "second": second,
        "nonces": None,
        "commitments": None,
        "challenge": None,
        "responses": None,
    }


def commit_nonces(state, nonce_message, nonce_first, nonce_second):
    """Stage 2: publish the two nonce commitments."""
    if not isinstance(state, dict) or state.get("phase") != "opened":
        raise ValueError("bad phase")
    nonce_message = _check_scalar(nonce_message)
    nonce_first = _check_scalar(nonce_first)
    nonce_second = _check_scalar(nonce_second)
    params = state["params"]
    first = _pow(params["g"], nonce_message) * _pow(params["h"], nonce_first) % _P
    second = _pow(params["g"], nonce_message) * _pow(params["h"], nonce_second) % _P
    committed = dict(state)
    committed["nonces"] = (nonce_message, nonce_first, nonce_second)
    committed["commitments"] = (first, second)
    committed["phase"] = "committed"
    return committed


def _challenge(state):
    params = state["params"]
    payload = b"|".join(
        [
            b"pedersen-eq|",
            str(params["g"]).encode(),
            b"|",
            str(params["h"]).encode(),
            b"|",
            str(state["first"]).encode(),
            b"|",
            str(state["second"]).encode(),
            b"|",
            str(state["commitments"][0]).encode(),
            b"|",
            str(state["commitments"][1]).encode(),
        ]
    )
    return int.from_bytes(hashlib.sha256(payload).digest(), "big") % _Q


def respond(state, message, blinding_first, blinding_second):
    """Stage 3: answer the Fiat-Shamir challenge for both openings."""
    if not isinstance(state, dict) or state.get("phase") != "committed":
        raise ValueError("bad phase")
    message = _check_scalar(message)
    blinding_first = _check_scalar(blinding_first)
    blinding_second = _check_scalar(blinding_second)
    challenge = _challenge(state)
    nonce_message, nonce_first, nonce_second = state["nonces"]
    answered = dict(state)
    answered["challenge"] = challenge
    answered["responses"] = (
        (nonce_message + challenge * message) % _Q,
        (nonce_first + challenge * blinding_first) % _Q,
        (nonce_second + challenge * blinding_second) % _Q,
    )
    answered["phase"] = "responded"
    return answered


def verify_proof(state):
    """Stage 4: verify the equality proof transcript."""
    if not isinstance(state, dict) or state.get("phase") != "responded":
        raise ValueError("bad phase")
    params = state["params"]
    first, second = state["first"], state["second"]
    nonce_first, nonce_second = state["commitments"]
    challenge = state["challenge"]
    z_message, z_first, z_second = state["responses"]
    left = _pow(params["g"], z_message) * _pow(params["h"], z_first) % _P
    right = nonce_first * _pow(first, challenge) % _P
    if left != right:
        return False
    left = _pow(params["g"], z_message) * _pow(params["h"], z_second) % _P
    right = nonce_second * _pow(second, challenge) % _P
    return left == right