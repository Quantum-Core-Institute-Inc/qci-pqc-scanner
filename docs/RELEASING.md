# Releasing

## Prepare the release

1. Update `version` in `pyproject.toml` and `__version__` in `src/qci_pqc/__init__.py`.
2. Add a summary to the [changelog](../CHANGELOG.md) and full notes at `docs/releases/v<VERSION>.md`. Use the version's tag as the filename, for example `v3.0.0.md`.
3. Update the current version and release-note link in the [README](../README.md), then open a pull request.

## Tag and publish

When the version change merges to `main`, the tag workflow creates the version tag and starts the release workflow. The release workflow builds the package, generates checksums, attaches [LIMITATIONS.md](LIMITATIONS.md), and publishes a link to the notes in that tag.

Use **Actions → tag → Run workflow** to tag an older commit explicitly. The workflow reads the version from the selected commit.
