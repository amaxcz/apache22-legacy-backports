# Sanitizer ITK overlay

`mpm-itk-apache22-overlay.patch` adds the Debian Wheezy ITK MPM to the Apache
source revision pinned by `patched-source.sha`. It is a project-maintained
rebase of the ITK patch series in the pinned Wheezy Debian source package.

The original series targets an older Apache 2.2 tree and contains context that
does not match the current patched source. The sanitizer workflow therefore
applies this rebased patch directly with `--fuzz=0`, rather than applying the
old series with relaxed context matching.

When `patched-source.sha` changes, regenerate and review this overlay against
the new source revision, then verify that it applies with `patch --fuzz=0`
before updating the workflow.
