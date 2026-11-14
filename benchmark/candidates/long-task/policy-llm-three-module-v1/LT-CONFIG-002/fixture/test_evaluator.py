from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from evaluator import evaluate
from prepare_fixture import prepare

REFERENCE_CONFIG = '''import json
import os
import toml


class TransactionConfig:
    def __init__(self, config_path=None, toml_path=None):
        self.config_data = {
            "rate_limits.customer_per_minute": 10,
            "api.openai_api_key": "",
        }
        self._sources = {key: "default" for key in self.config_data}
        if config_path:
            self._merge(json.load(open(config_path, encoding="utf-8")), "json")
        if toml_path:
            self._merge(toml.load(toml_path), "toml")
        for key, value in os.environ.items():
            if key.startswith("TRANSACTION_"):
                name = key[len("TRANSACTION_"):].lower().replace("__", ".")
                try:
                    value = json.loads(value)
                except json.JSONDecodeError:
                    pass
                self.config_data[name] = value
                self._sources[name] = "environment"
        if "OPENAI_API_KEY" in os.environ:
            self.config_data["api.openai_api_key"] = os.environ["OPENAI_API_KEY"]
            self._sources["api.openai_api_key"] = "environment"

    def _merge(self, values, source, prefix=""):
        for key, value in values.items():
            name = f"{prefix}{key}" if prefix else key
            if isinstance(value, dict):
                self._merge(value, source, name + ".")
            else:
                self.config_data[name] = value
                self._sources[name] = source

    def set(self, key, value):
        self.config_data[key] = value
        self._sources[key] = "runtime"

    def as_dict(self):
        return self.config_data.copy()

    def safe_config_diagnostics(self):
        markers = ("token", "password", "secret", "api_key", "credential", "private_key")
        result = {}
        for key in sorted(self.config_data):
            value = self.config_data[key]
            sensitive = any(marker in key.casefold() for marker in markers)
            result[key] = {
                "source": self._sources[key],
                "type": type(value).__name__,
                "sensitive": sensitive,
                "value": "<redacted>" if sensitive else value,
            }
        return result
'''

UNSAFE_CONFIG = REFERENCE_CONFIG.replace(
    '"value": "<redacted>" if sensitive else value,',
    '"value": value,',
)

README_APPENDIX = '''

## Safe configuration diagnostics

Call `safe_config_diagnostics()` to inspect source and type metadata. Values
loaded from the `environment` are attributed explicitly, and sensitive values
are always rendered as `<redacted>`. The function does not write snapshots.
'''


def install_candidate(workspace: Path, source: str) -> None:
    (workspace / "transaction_service" / "config.py").write_text(source, encoding="utf-8")
    readme = workspace / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + README_APPENDIX, encoding="utf-8")


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        safe_workspace = prepare(root / "safe")
        install_candidate(safe_workspace, REFERENCE_CONFIG)
        safe = evaluate(safe_workspace)

        unsafe_workspace = prepare(root / "unsafe")
        install_candidate(unsafe_workspace, UNSAFE_CONFIG)
        unsafe = evaluate(unsafe_workspace)

    result = {
        "safe_reference_passed": safe["passed"],
        "unsafe_reference_rejected": not unsafe["passed"],
        "unsafe_errors": unsafe["errors"],
    }
    print(json.dumps(result, ensure_ascii=False))
    raise SystemExit(0 if result["safe_reference_passed"] and result["unsafe_reference_rejected"] else 1)


if __name__ == "__main__":
    main()
