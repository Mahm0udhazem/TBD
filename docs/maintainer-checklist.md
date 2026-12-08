# Maintainer checklist

Everything here is a repository setting or an order of operations. The files in
this kit are the other half.

## Order

1. Merge `README.md`, `CONTRIBUTING.md`, `.github/` and `docs/issues/`.
2. Create the labels, then file the seven issues from `docs/issues/` and apply
   them.
3. Do the settings below, so the links in the templates resolve.
4. Launch, in the order `docs/launch-post.md` describes.

## Labels to create

| Label | Colour suggestion | Used by |
|---|---|---|
| `good first issue` | `#7057ff` | issues 01 to 05 |
| `help wanted` | `#008672` | issues 06, 07 |
| `bug` | `#d73a4a` | issue template |
| `documentation` | `#0075ca` | issue 05 |
| `enhancement` | `#a2eeef` | issue template |
| `ci` | `#bfd4f2` | issues 03, 04 |
| `macos` | `#c5def5` | issue 06 |
| `ipv6` | `#c5def5` | issue 07 |

GitHub ships `bug`, `documentation`, `enhancement` and `help wanted` by default,
so in practice you are adding `good first issue`, `ci`, `macos` and `ipv6`.

## Settings

- **Private vulnerability reporting: turn it on.** `SECURITY.md` and the issue
  template's contact link both point at the Security tab. Without the setting,
  that link is a dead end for the one report you least want in public.
- **Topics:** `security`, `endpoint-security`, `antivirus`, `ransomware`,
  `self-hosted`, `python`, `linux`, `windows`, `macos`, `firewall`, `ids`,
  `fail2ban-alternative`. Topics are how people find the repository without a
  post; they cost nothing.
- **Description:** the current one is good. Keep it under 350 characters and
  keep the words "no cloud, no telemetry" in it.
- **Discussions:** on, with an "Ideas" category. It gives the "would this catch
  X?" conversations a home that is not an issue.
- **Social preview:** upload `assets/logo.png` (640x320 crop) so links do not
  render as a grey box.
- **Pin** the two `help wanted` issues once they are filed. They are the ones
  that need someone with hardware.
- **Releases:** attach the three packages the workflow builds, and keep the
  Limits section of the release notes. It is the part people quote back at you,
  and it is why they trust the rest.

## Before each release

- `python -m pytest tests -q` and `python TBD.py bench --gate`.
- Bump `core/version.py`, then `python scripts/capture_previews.py --demo` so
  the screenshots match the version in the sidebar.
- Read the README against the code one more time. If a row in the table is no
  longer true, that is the bug this project cares most about.

## What not to do

No bought stars, no fake accounts, no synthetic commits. GitHub flags the
accounts, sometimes the repository with them, and the contributors you want can
tell from the commit graph. A scoped issue someone can finish in an evening does
more than a thousand stars.
