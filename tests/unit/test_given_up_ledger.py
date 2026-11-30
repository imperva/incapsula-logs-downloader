from GivenUpLedger import GivenUpLedger


def test_names_are_held_until_the_hold_expires(clock):
    ledger = GivenUpLedger(300, clock)
    ledger.hold(["a", "b"])
    assert ledger.is_held("a") and ledger.is_held("b") and not ledger.is_held("c")
    clock.advance(299.9)
    assert ledger.is_held("a")
    clock.advance(0.1)
    assert not ledger.is_held("a")


def test_expired_entries_are_forgotten(clock):
    ledger = GivenUpLedger(10, clock)
    ledger.hold(["a"])
    clock.advance(11)
    assert not ledger.is_held("a")
    assert len(ledger) == 0


def test_holding_again_extends_the_hold(clock):
    ledger = GivenUpLedger(10, clock)
    ledger.hold(["a"])
    clock.advance(8)
    ledger.hold(["a"])
    clock.advance(8)
    assert ledger.is_held("a")
