# Apache HTTP Server 2.2.22 — Patched Source (`patched-source`)

This branch contains the complete, fully patched C source tree of **Apache HTTP Server 2.2.22** for the [`apache22-legacy-backports`](https://github.com/amaxcz/apache22-legacy-backports/tree/main) project, with every custom patch applied as an individual commit on top of upstream `2.2.22` + Debian 7 Wheezy (`2.2.22-13+deb7u14`) fixes.

## Project Links

- **Main repository (patches, packaging, CI, docs):** https://github.com/amaxcz/apache22-legacy-backports/tree/main
- **Project portal & APT repository:** https://apache22-legacy-backports.dont-stop-me-now.com/
- **Security & VEX matrix:** https://apache22-legacy-backports.dont-stop-me-now.com/security/
- **Machine-readable VEX CSV:** https://apache22-legacy-backports.dont-stop-me-now.com/security.csv
- **GitHub Releases (`.deb` packages & source tarballs):** https://github.com/amaxcz/apache22-legacy-backports/releases
- **Patch commit history:** https://github.com/amaxcz/apache22-legacy-backports/commits/patched-source

## Hard ABI Invariants

All patches in this tree preserve binary compatibility with prebuilt third-party modules (including `libapache2-mod-php5`):

- `MODULE_MAGIC_NUMBER_MAJOR = 20051115` (`include/ap_mmn.h`)
- Unchanged `struct request_rec` layout (`include/httpd.h`)

## Static Dependencies & Packaging

Note that external/bundled static libraries (`OpenSSL 1.1.1zh` + 4 backports, `PCRE 8.45`, `zlib 1.4`, `Expat 2.11.0` + 4 PRs & `SYS_getrandom` fallback), `apr-util`, `libapache2-mod-rpaf`, and Debian/Ubuntu packaging rules live on the [`main`](https://github.com/amaxcz/apache22-legacy-backports/tree/main) branch (`patches/`, `packaging/`, `scripts/`).

---

_Upstream Apache 2.2.22 documentation is preserved in [`README`](README)._
