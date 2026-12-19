# Detection rule store

Use **Updates** to manage the built-in rules. To add a custom collection,
put it in its own folder, for example `rules/ELK-Yara`. See
[local rule folders](../README.md#add-a-local-rule-folder) for supported formats.

For a source build, run `scripts/sync-rules.ps1` to install YARA Forge Core,
SigmaHQ Core, Hayabusa and Chainsaw under `rules/active`. The generated
`rules/manifest.json` records the exact release or commit, download URL,
SHA-256, and installation time. `vamphunt/correlations.json` contains the
local cross-artifact rules and is kept in Git for review.

Community matches below Medium are not saved. Known Windows component-store
and Prefetch false positives from the Chainsaw system-binary rules are removed
before leads are shown. Check each match against its source before adding
it to a report as a confirmed finding.
