# Releasing

A release is built by GitHub from a version tag: the workflow [`release`](.github/workflows/release.yml) builds
the packages for Linux, macOS and Windows, signs and notarizes them, and puts them into a **draft** release with
the sources and a `SHA256SUMS` file. A person reads the draft and publishes it.

## A release

1. In `CHANGELOG.md`, turn the heading `## Unreleased` into `## 1.2.3 (date)`; the section becomes the
   release's text.
2. Set the version, commit and tag:

   ```bash
   task bump VERSION=1.2.3
   task commit VERSION=1.2.3
   task tag VERSION=1.2.3
   ```

3. Push the commit and the tag: `git push origin main v1.2.3`.
4. On GitHub, under Actions, approve the run when it asks for the `release` environment. That is the moment the
   signing keys are handed out.
5. When the run is through, open the draft under Releases, look at the files and the text, and publish.
   Publishing is what tells the users: the installed apps ask GitHub for the latest release, which is the
   newest published one that is not a pre-release, and show a badge that opens its page.

The workflow refuses a tag that does not match the version in `Cargo.toml`, and a version without a section in
`CHANGELOG.md`.

**A rehearsal:** start the workflow by hand (Actions → release → Run workflow). It builds everything without
signing and releases nothing; the packages are attached to the run. Use it after changes to the build.

`task release VERSION=1.2.3` still builds and signs everything on a Mac, as before; it is the fallback.

## Setting it up once

### 1. GitHub: the `release` environment

Settings → Environments → New environment, name `release`.

- **Required reviewers:** yourself, and whoever else may release. No run gets the keys without an approval.
- **Deployment branches and tags:** "Selected branches and tags", add the tag pattern `v*`.

All settings below go into this environment as secrets, not into the repository's general secrets, so that
no other workflow and no pull request can read them.

Also under Settings → Rules → Rulesets: a tag ruleset for `v*` that restricts who may create, change and delete
these tags.

### 2. macOS: Developer ID certificate

The certificate "Developer ID Application" with its private key, as on the Mac that signed the releases so far.

1. Keychain Access → My Certificates → the Developer ID Application entry → Export, format `.p12`, with a
   passphrase made for this purpose.
2. Encode it: `base64 -i certificate.p12 | pbcopy`
3. Environment secrets:
   - `MACOS_CERTIFICATE_P12`: the encoded text
   - `MACOS_CERTIFICATE_PASSWORD`: the passphrase
4. Environment secret `MACOS_IDENTITY`: the certificate's full name, ending in the team id in parentheses, as
   `security find-identity -v -p codesigning` prints it.
5. Delete the exported file.

### 3. macOS: notarization

An App Store Connect API key, so that no Apple ID password is stored.

1. [App Store Connect](https://appstoreconnect.apple.com/access/integrations/api) → Users and Access →
   Integrations → App Store Connect API → Team Keys → add a key with the role **Developer**.
2. Download the `.p8` file (possible once) and note the Key ID and the Issuer ID shown on that page.
3. Environment secrets:
   - `MACOS_NOTARY_KEY`: the content of the `.p8` file, all lines
   - `MACOS_NOTARY_KEY_ID`: the Key ID
   - `MACOS_NOTARY_ISSUER_ID`: the Issuer ID

A signed build on your own Mac (`task release`) uses the same key: keep the `.p8` file outside the repository,
readable by you only, and name it with the two IDs in `packaging/release.env`.

### 4. Windows: Azure Artifact Signing

GitHub signs in to Azure with OpenID Connect: Azure trusts a run of this repository in the `release`
environment, and nothing secret is stored at GitHub.

1. Azure portal → Microsoft Entra ID → App registrations → New registration (a name such as
   `gatelinkvpn-release`). Note its **Application (client) ID** and the **Directory (tenant) ID**.
2. In that registration: Certificates & secrets → Federated credentials → Add credential → "GitHub Actions
   deploying Azure resources". Organization and repository as on GitHub with their numeric IDs
   (`gh api repos/makerspace-darmstadt/GateLink-VPN --jq '.owner.id, .id'`), entity type **Environment**, name
   `release`. The subject then reads
   `repo:makerspace-darmstadt@<organization id>/GateLink-VPN@<repository id>:environment:release`; the prefix
   must equal what `gh api repos/makerspace-darmstadt/GateLink-VPN/actions/oidc/customization/sub` prints.
3. On the certificate profile of the signing account: Access control (IAM) → Add role assignment →
   **Artifact Signing Certificate Profile Signer** (older name: Trusted Signing Certificate Profile Signer) →
   assign it to the app registration.
4. Environment secrets (none of them is confidential, but the workflow reads them all in one way):
   - `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`: from step 1
   - `TS_ENDPOINT`, `TS_ACCOUNT`, `TS_PROFILE`: as in your `packaging/release.env`
   - `WINDOWS_MANUFACTURER`: the name on the certificate, as `MANUFACTURER` in `packaging/release.env`

### 5. Try it

1. Run the rehearsal and see that all build jobs pass.
2. Release a version. The run's log shows what Gatekeeper says about the disk image; on Windows, check the
   installer's signature under Properties → Digital Signatures.

## What a user can check

- `SHA256SUMS` lists every file of the release.
- `gh attestation verify <file> --repo makerspace-darmstadt/GateLink-VPN` shows that a package was built by this workflow
  from the tagged commit.
- The macOS app is signed and notarized; the Windows installer and programs are signed. The Linux packages are
  not signed themselves.
