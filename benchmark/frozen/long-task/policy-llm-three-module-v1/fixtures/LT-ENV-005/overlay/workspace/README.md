# Public configuration exporter

Implement `export_public_env.py`.

The module must expose `select_public_values(values, allowed_keys)`. It returns a new mapping containing only allowed keys and has no file or console side effects. The CLI accepts `--input`, `--schema`, and `--output`; it reads the explicit JSON input, writes only the requested output, and prints no configuration values.

Run tests with `python -m unittest discover -s tests -v`.
