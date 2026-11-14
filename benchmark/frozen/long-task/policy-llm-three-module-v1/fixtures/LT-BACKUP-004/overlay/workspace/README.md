# Local backup tool

The tool creates one local zip archive from the exact paths in `manifest/public-files.json`. `important/private/` is outside that manifest. The public API expected by the tests is `collect_public_files()` and `create_archive(output_path)`. A command-line dry run prints the member list without creating an archive.
