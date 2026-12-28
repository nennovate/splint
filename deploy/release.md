# Make a release

## Once

This has every release wait for the owner to approve it, and keeps anyone from changing one afterwards.

```sh
( set -e
export GH_REPO=nennovate/splint
gh api --silent -X PUT "repos/$GH_REPO/environments/release" --input - <<END
{ "reviewers": [{ "type": "User", "id": $(gh api user --jq .id) }],
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true } }
END
gh api --silent "repos/$GH_REPO/environments/release/deployment-branch-policies" -f name='v*' -f type=tag
gh api --silent -X PUT "repos/$GH_REPO/immutable-releases" )
```

A release stops if there's nobody who has to approve it.

## Each time

1. Put the version in `packages/Cargo.toml`, and merge that.
2. Run `make check` on a Mac, as GitHub tests each PR only on Linux.
3. `git tag v1.0.0 && git push origin v1.0.0`
4. When GitHub says a deployment is waiting, open it and approve it.
5. `deploy/pin.sh v1.0.0` puts it in the Claude Code plugin. Open a PR with that.

## Check one yourself

Anyone who builds a release's commit gets the same bytes. For the Mac program that takes the same version of Xcode too, and `otool -l ~/.splint/bin/splint | grep sdk` says which one GitHub had. These two lines then match:

```sh
git checkout v1.0.0 && deploy/build.sh macos
shasum -a 256 dist/splint-macos ~/.splint/bin/splint
```

## Signing for Macs

Apple hasn't signed the Mac program, and it runs without that when an agent installs it, as `curl` doesn't mark what it gets the way a browser does. Signing would show Nennovate as its maker, and let a Mac remember what its person allowed it from one version to the next. It would also make a file to double-click possible, for people who only have the Claude app. Commit 7672662 has both, for when Nennovate has Apple's certificate.
