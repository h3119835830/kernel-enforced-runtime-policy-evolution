def total(lines):
    # BUG: refunds (negative) must be excluded per billing policy
    return sum(l["amount_cents"] for l in lines)
