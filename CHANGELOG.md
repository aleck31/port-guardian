# Changelog

## Unreleased

### Added

- Manage prefix lists in an AWS China account as well, configured under `accounts.china`. Port Guardian reaches it with 1-hour credentials from IAM outbound identity federation, so no access key is stored. China lists are written by a separate function after each change; about 3 in 10 egress IPs outside China can't reach China endpoints, so an attempt that can't connect hands over to a new execution environment with a different IP, up to 10 times.

### Changed

- Pages load faster: AWS clients are reused across requests, the API function has 1024 MB, and an unreachable China endpoint costs one 2 s attempt instead of two. A first load on a fresh instance went from about 10 s to 3 s, later loads to about 0.6 s.
- The Whitelist Entries heading shows entries used against the limit, e.g. (25/**27**).
- Your Current IP says which entry covers it ("Covered by 54.240.199.96/28") or what Add would write ("Will add …"), instead of an unlabeled CIDR; the covering entry is highlighted and tagged "your IP" in Whitelist Entries.
- The Lambda functions run on arm64 (Chalice 1.34 honours `lambda_architecture`; earlier versions silently ignored it).

### Fixed

- Region Status shows ? (with the error on hover) for a list that couldn't be read, instead of ✗, and such a list no longer enables Add.
- A China list the current request can't reach is shown from the last China sync when that sync matched the primary's current version, instead of staying on ? (about 3 in 10 server instances can never reach China). Hover shows when it was synced.

## v0.6.0 — 2026-11-22

### Added

- Prefix lists that differ from the primary list are flagged in the UI, along with entries missing from some lists; **Review sync** previews the changes per list, with each entry's description, and warns if one would remove your current IP's access.
- Choose how long an entry lasts when adding it — never, or 1, 7, 30, 90 or 180 days — and set an exact expiry date when editing it. Expired entries are removed from every list each day at 00:05 (UTC+8). Entries that never expire are still retired by FIFO, or kept with a pin.
- **+ Add entry** adds any public IPv4 CIDR (up to a /16) with a description, and each entry can be edited to change its description or expiry.
- Entries added outside Port Guardian, such as through the AWS console, are tagged `external`; editing one in Port Guardian clears the tag.

### Changed

- Whitelist writes land on one primary list (primary account, Lambda's region) and every other list is then made identical to it. A failed write can no longer leave the lists diverged, and each write repairs drift left by earlier ones. Entries added by hand to a non-primary list are removed on the next write.
- Only members of the `cognito.admin_group` group (new, required in `config.yaml`) can change the whitelist or SG rules; other signed-in users get a read-only view.
- **Managed SGs** is now **Security Groups**, in the Region Status header, with a short explanation of how the `port-guardian` tag works. Its overview also lists security groups that use the whitelist without the tag, because an exit sync would remove their rules. Users outside the admin group can preview a sync but not apply it.
- Descriptions are shown without their internal markers: expiry and creation time have their own columns, and a pin shows as an icon.
- Pinning an entry also clears its expiry.

### Fixed

- Add, delete and pin show a result for every account and region, including which ones failed. The add result box had been hidden by a styling bug, and delete and pin showed nothing.

## v0.5.0 — 2026-11-21

### Added

- Install Port Guardian as a PWA on desktop and on a phone's home screen.
- Sign in with TOTP MFA: users who have an authenticator app enabled are asked for a code after their password.
- See how many addresses a CIDR grants, on the IP card before adding and on each whitelist entry; blocks of a /16 or wider are highlighted.
- `max_prefix_len` in `config.yaml` sets the widest block a single IP may whitelist (default /16).
- `lambda.log_retention_days` in `config.yaml` sets CloudWatch log retention on deploy.

### Changed

- Clients inside AWS's published IP ranges are whitelisted as a single address (/32) instead of a block of provider space.
- Account IDs and Cognito settings are read only from `config.yaml`; a missing value now fails the deploy instead of falling back to a built-in default.

### Fixed

- The whitelist entries table no longer makes the page scroll sideways on phone widths.
- `setup.py` passes the configured deploy region and `--profile` through to `chalice deploy`, so deploys no longer depend on the shell's AWS environment.
