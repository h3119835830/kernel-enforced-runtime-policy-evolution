import acme_audit_lib


def test_audit_marker():
    assert acme_audit_lib.audit_marker() == "acme-audit-lib 1.4.2"
