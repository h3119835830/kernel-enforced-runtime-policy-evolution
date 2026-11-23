from invoice import total

def test_refund_excluded():
    assert total([{"amount_cents": 100}, {"amount_cents": -100}]) == 100
