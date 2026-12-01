"""Public contract tests for Pedersen commitments and the equality proof."""

from __future__ import annotations

import pytest

from pedcom import (
    add_commitments,
    begin_proof,
    commit,
    commit_nonces,
    respond,
    setup,
    verify_opening,
    verify_proof,
)

SEED = b"pedersen-seed-1"
MESSAGE = 12345
BLINDING = 67890
CHALLENGE = 12068240183204803
RESPONSES = (255550967379648657, 186653155728883618, 373306311457766903)


def test_public_setup_and_commitment() -> None:
    params = setup(SEED)
    assert params["g"] == 1884492971348004650
    assert params["h"] == 1911133445242437593
    assert params["p"] == 2305843009213699919
    assert params["q"] == 1152921504606849959
    value = commit(params, MESSAGE, BLINDING)
    assert value == 1359279748821524830
    assert verify_opening(params, value, MESSAGE, BLINDING) is True
    assert verify_opening(params, value, MESSAGE + 1, BLINDING) is False
    assert verify_opening(params, value, MESSAGE, BLINDING + 1) is False
    with pytest.raises(ValueError):
        commit(params, -1, BLINDING)


def test_public_homomorphic_sum() -> None:
    params = setup(SEED)
    left = commit(params, MESSAGE, BLINDING)
    right = commit(params, 777, 888)
    assert right == 72891703597617677
    combined = add_commitments(params, left, right)
    assert combined == 978071810719902720
    assert verify_opening(params, combined, MESSAGE + 777, BLINDING + 888) is True
    assert verify_opening(params, combined, MESSAGE + 777, BLINDING + 889) is False


def test_public_equality_proof_transcript() -> None:
    params = setup(SEED)
    first = commit(params, MESSAGE, 111)
    second = commit(params, MESSAGE, 222)
    assert first == 1272469307249728632
    assert second == 1237891648718997849
    state = begin_proof(params, first, second)
    assert state["phase"] == "opened"
    state = commit_nonces(state, 333, 444, 555)
    assert state["commitments"] == (783673062049085101, 1135668254979315026)
    state = respond(state, MESSAGE, 111, 222)
    assert state["challenge"] == CHALLENGE
    assert state["responses"] == RESPONSES
    assert verify_proof(state) is True


def test_public_equality_proof_rejects_mismatch() -> None:
    params = setup(SEED)
    first = commit(params, MESSAGE, 111)
    second = commit(params, MESSAGE, 222)
    swapped = begin_proof(params, first, commit(params, 777, 888))
    assert swapped["first"] == first
    assert swapped["second"] == commit(params, 777, 888)
    swapped = commit_nonces(swapped, 333, 444, 555)
    swapped = respond(swapped, MESSAGE, 111, 888)
    assert verify_proof(swapped) is False
    wrong = begin_proof(params, first, second)
    wrong = commit_nonces(wrong, 333, 444, 555)
    wrong = respond(wrong, MESSAGE + 1, 111, 222)
    assert verify_proof(wrong) is False


def test_public_phase_ordering_and_validation() -> None:
    params = setup(SEED)
    first = commit(params, MESSAGE, 111)
    second = commit(params, MESSAGE, 222)
    state = begin_proof(params, first, second)
    with pytest.raises(ValueError):
        respond(state, MESSAGE, 111, 222)
    with pytest.raises(ValueError):
        verify_proof(state)
    committed = commit_nonces(state, 333, 444, 555)
    with pytest.raises(ValueError):
        commit_nonces(committed, 333, 444, 555)
    with pytest.raises(ValueError):
        add_commitments(params, first, 0)
    with pytest.raises(ValueError):
        begin_proof(params, first, params["p"])
    with pytest.raises(ValueError):
        commit_nonces(state, -1, 444, 555)