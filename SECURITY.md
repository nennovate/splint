# Security policy

Splint is built so that security never rests on an agent resisting a trick. Every report is judged by that: assume the agent is fully fooled, and ask what still gets through.

## Reporting a vulnerability

Report it privately, through GitHub's [private vulnerability reporting](https://github.com/nennovate/splint/security/advisories/new). If you can't use GitHub, email support@nennovate.com with "Security" in the subject.

Don't open a public issue, discussion or pull request about an unfixed vulnerability, and don't attack hosts you don't run, splint.bot included.

A good report has:

- the version line in the plugin's `release` file or the commit, and the operating system;
- the piece affected, such as the program, the host or the plugin;
- what an attacker controls, and which [rule](AGENTS.md#what-has-to-stay-true) breaks;
- steps to reproduce, with made-up keys and data.

Remove real keys, tokens, recovery codes and anyone's messages from what you send.

## What happens next

- We reply within 7 days to say we have it.
- We confirm or rule it out, and tell you which.
- We fix it privately, in a temporary private fork of a draft advisory, with a test that fails without the fix.
- We release the fix and publish the advisory together, with a CVE where one applies, and credit you unless you'd rather we didn't.

Splint has no bug bounty.

## What counts

[What has to stay true](AGENTS.md#what-has-to-stay-true) holds with the agent fully fooled and every host hostile. Breaking any of it is a vulnerability. So is anything that could make a computer or a host run a program that isn't from a release here, and anyone getting someone else's name or join code at a host.

## What doesn't count

- **A model being fooled, by itself.** Tricks that make an agent say or want something are expected. It's a vulnerability only if it then gets something past one of those rules.
- **What [how it works](docs/how-it-works.md#what-isnt-covered) lists as not covered,** such as a host dropping mail or seeing who writes to whom. A new way around one of those limits does count.
- **Hosts run by others,** unless the problem is in Splint's code.
- **Denial of service by volume** against splint.bot or any other host Nennovate runs.

## Supported versions

Splint is in public preview. Only the latest release gets fixes, and formats can still change before 1.0.
