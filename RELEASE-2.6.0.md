# QCI Crypto Inventory 2.6.0

## Application and library graph

- Group findings under the nearest supported package or build manifest, with the scan root as the fallback. Record the application path and boundary evidence.
- Link supported direct PyCA calls to the dependency declared by their application. Report an exact declared pin, a version recorded in a Poetry lockfile, or an unknown version.
- Export application and library relationships in CycloneDX 1.6. Scan-generated finding references are derived from evidence so unrelated findings can be added without renumbering existing links.
- Report an OpenSSL package build when an ELF import in a flattened Debian-family root filesystem archive has a unique compatible file and matching installed-package ownership evidence. The existing 50 MB extraction limit applies. Runtime loader verification and layered image version attribution remain outside this release.

## Benchmark 2.6.8

The pre-release graph milestone on main through PR #322 retained **371 of 410** detections (90.5%), **zero crypto false positives**, and **340 ticket-ready findings**. The public corpus retained **84.6% library-version accuracy**. Dedicated fixtures verify application-scoped Python versions and distinct OpenSSL package builds behind the same ABI. See [operator guidance](docs/OPERATOR.md) and [scanner limitations](docs/LIMITATIONS.md).
