# Signing for Macs

A release's Mac program is signed with a certificate that says who made it, and Apple looks it over. A Mac then runs it without a warning, and remembers what its person allows it. Nothing goes to any App Store.

Only the Apple account's holder can make that certificate, and Apple has no way to do it by script. This is done once, on a Mac, and takes about ten minutes.

## Once

**1. See whose name Macs will show.** Open [Membership details](https://developer.apple.com/account#MembershipDetailsCard). It has to be the company's name. If it's a person's, [ask Apple to move the account to the company](https://developer.apple.com/help/account/membership/updating-your-account-information/) before anything else, which needs its D-U-N-S number. A release stops if the certificate isn't Nennovate's.

**2. Make the certificate.** In Xcode, open Settings, then Accounts. Pick the team and click Manage Certificates. Click +, then Developer ID Application. Control-click the new one, choose Export Certificate, and save it to the Desktop as `splint`, with a new password.

**3. Make a key for Apple's check.** In [App Store Connect](https://appstoreconnect.apple.com/access/integrations/api), under Team Keys, click +. Call it Splint, with the Developer role, which can't touch money or people. Download it to the Desktop, and leave the page open for step 4.

**4. Put them where only a release can use them.** Paste this into Terminal. It asks for the certificate's password, then the Key ID and the Issuer ID on that page.

```sh
( set -e
cd ~/Desktop
export GH_REPO=nennovate/splint
gh api --silent -X PUT "repos/$GH_REPO/environments/release" --input - <<END
{ "reviewers": [{ "type": "User", "id": $(gh api user --jq .id) }],
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true } }
END
gh api --silent "repos/$GH_REPO/environments/release/deployment-branch-policies" -f name='v*' -f type=tag
gh api --silent -X PUT "repos/$GH_REPO/immutable-releases"
base64 -i splint.p12 | gh secret set APPLE_CERTIFICATE_BASE64 --env release
base64 -i AuthKey_*.p8 | gh secret set APPLE_KEY_BASE64 --env release
gh secret set APPLE_CERTIFICATE_PASSWORD --env release
gh secret set APPLE_KEY_ID --env release
gh secret set APPLE_ISSUER_ID --env release
gh secret list --env release )
```

It ends with a list of five. Move `splint.p12`, its password and the `AuthKey` file into your password manager, and delete them from the Desktop.

A PR can't reach any of the five, even one that changes the workflow. GitHub gives them only to a tag that starts with `v`, after you approve that run. A published release can't be changed afterwards either.

## Each release

1. Put the version in `packages/Cargo.toml`, and merge that.
2. `git tag v1.0.0 && git push origin v1.0.0`
3. When GitHub says a deployment is waiting, open it and approve it.
4. `deploy/pin.sh v1.0.0` puts it in the Claude Code plugin. Open a PR with that.

## Check one yourself

Signing changes the file, so its hash isn't the one a build gives. This takes the signature out of the comparison:

```sh
git checkout v1.0.0
deploy/build.sh macos
deploy/same.sh dist/splint-macos ~/.splint/bin/splint
```
