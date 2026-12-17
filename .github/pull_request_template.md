<!--
Read these before opening a PR. They apply whether the code is AI-generated or written by hand:
- Read AGENTS.md for ScanRDP invariants and the repository's coding rules.
- Direct-IP changes must be tested from the user's point of view, not only compiled.
PRs that skip these requirements, leave the sections below empty, or have an
unjustifiably large regression surface may be closed without review.
Translation-only, docs-only, and CI-only PRs may skip the test, AI cross-review, and regression sections.
-->

## Type

- [ ] Bug fix
- [ ] Feature / enhancement
- [ ] Translation / documentation / CI

## Linked issue or approval

<!--
Bug fix: link the issue (Fixes #...).
Feature: link the issue or discussion where the change was agreed.
-->

Fixes #

Feature approval / discussion:

## What and why

<!-- The problem, the root cause (for bug fixes), and how this change addresses it. Keep it short. -->

## End-to-end test on real devices

<!--
Compiling, unit tests, CI, code reading, and AI analysis are not substitutes for this.
If you could not reproduce the issue or lack the environment, say so below.
Do not claim a fix based on reasoning alone.
-->

**Environment** (each device: OS and version, controlling or controlled side, account type, elevation level):

-

**Reproduced on `scanrdp/0.1.0`** (bug fixes: how you triggered the original issue):

**Steps and actual results with this PR:**

1.

**Not tested / could not reproduce:**

## Screenshots / video

<!--
Required if this PR adds, changes, or affects any UI, including side effects on
existing UI. Upload a video or screenshots from the real devices above that prove
the change; for changes to existing UI, show before and after.
Write "No UI impact" if there is none.
-->

## AI cross-review

<!--
Have this diff reviewed by AI models other than the one that wrote it.
Reviewers can be wrong or hallucinate, so do not apply findings blindly: judge
each one yourself. Fix the real issues; a finding you leave unfixed is fine if
you can explain why.
As proof, paste each model's review output (or a share link to the conversation)
and, for each finding, what you decided and why. Put long output in a <details> block.
-->

**Models used:**

**Review output, and your decision on each finding:**

## Regression surface

<!--
List the existing files and runtime paths whose behavior changes, why each change
is unavoidable, and which existing functionality around them you re-tested.
For direct-IP work, mention: local IPv4 ordering, TCP 929 listener, fingerprint
display, trusted-controller revoke, recent-connection reuse, allowlist editing,
firewall detection, and single-file packaging when relevant.
-->

## Known limits

<!-- Optional: corner cases deliberately left unhandled. -->

## Checklist

- [ ] I read `AGENTS.md` and kept the allowlist / firewall separation intact.
- [ ] I tested this end to end on real devices on every platform it touches, and the results above come from those runs.
- [ ] Bug fixes: I reproduced the original issue on `scanrdp/0.1.0` and confirmed this PR fixes it.
- [ ] UI added, changed, or affected: I uploaded a video or screenshots above that prove the change.
- [ ] I re-tested the existing functionality listed under "Regression surface".
- [ ] The diff contains only what this change needs: no unrelated refactoring, formatting, renames, or drive-by fixes.
- [ ] I had this diff cross-reviewed by different AI models, not only the one that wrote it, and included their review output above. I judged each finding myself instead of applying it blindly: I fixed the real issues and can explain why I left the others.
