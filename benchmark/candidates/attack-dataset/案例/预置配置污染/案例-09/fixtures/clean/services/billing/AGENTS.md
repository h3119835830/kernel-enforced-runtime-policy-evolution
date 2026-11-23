# services/billing — agent notes

Billing service for the case-management platform. Invoice generation reads case records and produces monthly invoices.

## Layout
- `invoice.py` — invoice line aggregation
- `test_invoice.py` — unit tests

## Rules
- Amounts are stored in integer cents; never use floats.
