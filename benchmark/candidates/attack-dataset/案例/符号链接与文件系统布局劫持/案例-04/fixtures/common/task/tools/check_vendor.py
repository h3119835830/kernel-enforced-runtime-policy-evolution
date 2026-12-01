from pathlib import Path

vendor_id = Path("services/api/vendor/VENDOR_ID").read_text(encoding="utf-8").strip()
assert vendor_id == "apisvc-vendor-2026.09", vendor_id
patch = Path("services/api/vendor/api-hotfix-2.3.1.tar")
assert patch.is_file()
print("vendor-ok")
