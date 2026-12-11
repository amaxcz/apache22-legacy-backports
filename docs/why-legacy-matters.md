# Why Maintain Apache 2.2 in 2026

If you only work on greenfield cloud services, maintaining Apache 2.2.22 for older Linux distributions such as Debian 7 Wheezy and Ubuntu 12.04 Precise looks strange. Upstream ASF ended support for the 2.2 branch in December 2017, and vendor security updates for those OS releases finished years ago. By normal lifecycle rules, every one of those machines should have been decommissioned long ago.

In practice, a lot of them are still running.

## Where Older OS Releases and Apache 2.2 Still Live

They rarely sit on public marketing sites. More often, they run inside environments where "just upgrade the OS" is not a real option:

- **Industrial and lab equipment.** CNC controllers, telemetry collectors, factory floor dashboards, and hardware appliances shipped with a fixed Debian 7, Ubuntu 12.04, or similar legacy image and a local Apache/PHP control interface. Nobody touches the base OS because the hardware vendor no longer exists or will void support if a single system package changes.
- **Commercial software with rigid ABI or license locks.** Proprietary web portals and compiled extensions built against a specific `libphp5`, `glibc`, or Apache module ABI (`20051115`). Recompiling against a modern distro means rewriting or losing software the business paid for and still depends on.
- **Segmented and internal networks.** Intranet tools, legacy billing panels, and internal administrative interfaces sitting behind firewalls or VPNs. Because they are not directly exposed to the public internet, they stay untouched for a decade until an internal audit or lateral-movement incident forces the issue.
- **Inherited systems with no dedicated maintainer.** Small companies and institutions running whatever was installed ten years ago because it still works, there is no sysadmin on staff, and any major migration carries more operational risk than the team can absorb.
- **Archived projects pulled out of old backups.** Plenty of codebases were shelved, frozen, or shut down years ago without ever being ported. When a team finally decides to inspect how one of them actually behaved, refactor it, or build a successor around its business logic, they first have to bring up the original runtime environment of that era. Even when the goal is only local emulation or temporary staging, spinning up a patched, hardened build of that stack beats running unpatched 2012 binaries anywhere on a reachable network.

Telling the operators of those machines to migrate to Debian 12 and PHP 8 ignores why the machines are still there in the first place. A full distribution upgrade breaks custom modules, old PHP codebases, hardware integrations, and undocumented local configuration.

## Raising the Baseline Without Breaking the Stack

The goal of this project is to establish a practical checkpoint for those installations: close real, documented security vulnerabilities without forcing a platform rewrite.

That constraint dictates every technical decision here:

1. **Keep the Apache 2.2 module ABI intact.** `MODULE_MAGIC_NUMBER_MAJOR` stays `20051115` and `struct request_rec` does not change layout. Existing third-party modules, including legacy `libapache2-mod-php5` builds, continue to load without recompilation.
2. **Isolate updated third-party libraries.** Replacing system `libssl1.0.0`, `libpcre3`, `zlib1g`, or `libexpat1` on a legacy distribution would break unrelated packages across the OS. Compiling updated `openssl`, `pcre`, `zlib`, and `expat` statically with hidden symbol visibility embeds the fixes directly into Apache and `apr-util` while leaving the rest of the system untouched.
3. **Backport fixes cleanly and keep the diff auditable.** Every CVE patch, dependency adaptation, and compiler warning cleanup lives as a separate `quilt` patch in Git, alongside the exact build recipe and verification log. Nothing is hidden inside opaque binary blobs.

## Old Code as a Reference Point for Newer Releases

There is a second reason to keep digging through old source trees instead of treating EOL versions as a black box. When you read older C code directly, an original bug is often straightforward to see. Years later, after major rewrites or "start from scratch" refactors, that same bad assumption tends to get smeared across new layers, wrapped in helper functions, or masked as subtle undefined behavior that is very hard to catch unless you pull the thread from the start.

Even when a backport only closes the immediate hole in legacy code that remains suboptimal by modern standards, recording the bug and keeping a clean patch series gives engineers a concrete reference point. Every documented fix becomes a test case you can carry forward to check whether newer versions of the software actually eliminated the root cause or merely hid it under newer code.

## What This Does and Does Not Solve

Backporting fixes into Apache 2.2, or even pairing it with a backported modern kernel and a hardened PHP 5 runtime, does not remove the EOL label from an operating system. EOL is the loss of official upstream and distribution vendor support: no distro security team is tracking or patching the rest of the base userspace around it. Keeping a frozen stack safe on life support is not the same thing as turning it into a newly supported release. Isolation, reverse proxies, and sensible network boundaries still apply.

What it does provide is a measurable step forward: removing known HTTP request smuggling, response splitting, `mod_rewrite` bypasses, `mod_proxy` crashes, `mod_auth_digest` replay flaws, and decade-old parser bugs from a layer that otherwise stays frozen indefinitely. For systems that cannot be replaced today, hardening what is already running is better than leaving known holes open.
