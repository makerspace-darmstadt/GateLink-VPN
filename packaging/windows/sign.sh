#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Sign Windows programs, libraries and installers with Azure Artifact Signing (formerly Trusted Signing),
# from any system, with Jsign. Used by build.sh:
#
#     az login
#     TS_ENDPOINT=weu.codesigning.azure.net TS_ACCOUNT=<account> TS_PROFILE=<certificate profile> \
#         MANUFACTURER="<name on the certificate>" SIGN="sh packaging/windows/sign.sh" sh packaging/windows/build.sh
#
# TS_ENDPOINT: the endpoint of the region the signing account is in (weu = West Europe, neu = North Europe, …).
# The signed-in Azure user needs the role "Artifact Signing Certificate Profile Signer" on the profile.
# Needs the Azure CLI (az) and Jsign 7 or later (https://ebourg.github.io/jsign/; Homebrew: jsign).
# The service adds a timestamp itself, so the signatures stay valid after the three-day certificate ran out.
# The access token is valid for about an hour and is handed to Jsign as an argument: for that long, other
# programs of yours on this machine could read it from the process list.
set -eu
: "${TS_ENDPOINT:?set TS_ENDPOINT, e.g. weu.codesigning.azure.net}"
: "${TS_ACCOUNT:?set TS_ACCOUNT to the signing account}"
: "${TS_PROFILE:?set TS_PROFILE to the certificate profile}"
[ $# -gt 0 ] || { echo "usage: sign.sh <file>..." >&2; exit 1; }
command -v jsign >/dev/null || { echo "jsign is not installed" >&2; exit 1; }
# TS_TOKEN_FILE: a file with an access token fetched earlier (the release workflow: its sign-in to Azure is
# good for five minutes only, less than the build takes)
if [ -n "${TS_TOKEN_FILE:-}" ]; then
    token=$(cat "$TS_TOKEN_FILE")
    [ -n "$token" ] || { echo "TS_TOKEN_FILE: no token in $TS_TOKEN_FILE" >&2; exit 1; }
else
    token=$(az account get-access-token --resource https://codesigning.azure.net --query accessToken -o tsv) || {
        echo "no access token: run 'az login' first" >&2; exit 1; }
fi
# one call for all files: Jsign fetches the certificate once per call, and every call counts against the quota
jsign --storetype TRUSTEDSIGNING --keystore "$TS_ENDPOINT" --storepass "$token" \
    --alias "$TS_ACCOUNT/$TS_PROFILE" "$@"
