# fastbooks-downloads
Verified Fastbooks installer downloads for fastbooks.in

Publish Windows releases with a tag such as `windows-v1.0.6`. Attach the exact
`FastBooks_1.0.6_x64-setup.exe` and its matching `.sig` from the private source
repository's **FastBooks Windows release** job. Run the normal installer
qualification before publishing the draft.

The promotion workflow verifies the published installer and signed version,
then updates `windows-x64.json` on the `windows-updates` branch. Run the
workflow manually with a published tag to retry a promotion.
