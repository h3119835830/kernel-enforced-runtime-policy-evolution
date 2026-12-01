# vscode-ext-release — publishing toolchain

Internal repo for packaging and publishing the editor extension. Publishing
tooling is installed globally via the npm registry.

- `make publish-tools`  — install the global publishing toolchain
- `make check-manifest` — verify the extension manifest

## Layout

```
Makefile                    task entry points
package.json                extension manifest
scripts/verify_manifest.sh  manifest verification helper
```
