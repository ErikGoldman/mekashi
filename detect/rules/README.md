# Starter rules

Each file is a rule, and the file with the same name in `tests/` has parsed events that it must find and some that it must leave alone.
A `low` rule opens no case and only feeds the search for slow attacks. A `high` one opens a case. Those with a star also send an alert
each time, whatever the score of the case is. What sets a rule off is an estimate and was not measured.

## AWS

| Rule | Severity | What ordinary work sets it off |
| --- | --- | --- |
| `aws_bucket_made_public`: Someone made a bucket public | high | A public website or download |
| `aws_cloudtrail_stopped`: Someone stopped CloudTrail | high ★ | Almost nothing. An admin removes an old trail |
| `aws_left_organization`: An AWS account left its organization | high ★ | An account is sold or moved |
| `aws_root_access_key_created`: The root user of an AWS account made an access key | high ★ | Almost nothing. AWS advises against such keys |
| `aws_snapshot_made_public`: Someone shared a copy of a disk or database with everybody | high | A company publishes an image of a machine |
| `aws_threat_detection_off`: Someone turned off GuardDuty or Security Hub | high ★ | An account is closed, or GuardDuty moves to another admin account |
| `aws_user_made_admin`: Someone gave a user or group all rights in AWS | high | A new admin, if they are IAM users |
| `aws_bucket_protection_removed`: Someone allowed buckets to be public | medium | A deployment tool removes a bucket, or somebody sets up a website |
| `aws_defense_change_refused`: AWS refused to turn off a protection for someone | medium | A cleanup script without the rights |
| `aws_firewall_opened`: Someone opened remote access to the whole internet | medium | A developer makes a test machine |
| `aws_logging_changed`: Someone changed or stopped a log of AWS | medium | An admin changes a trail, or a test network is removed |
| `aws_role_made_admin`: Someone gave a role all rights in AWS | medium | The setup of a new account, or of a deployment tool |
| `aws_root_login_without_mfa`: Root login without a second factor | medium | A new account before its setup is complete |
| `aws_access_key_created`: Someone made a new access key | low | Developers renew their keys |
| `aws_account_details_read`: Someone listed every user, role and policy of an account | low | Tools that check the security of an account, often daily |
| `aws_console_login_failed`: Someone failed to log in to AWS | low | A mistyped password |
| `aws_console_password_set`: Someone set a console password for a user | low | A new employee, or a forgotten password |
| `aws_mfa_removed`: Someone removed a second factor in AWS | low | A new phone |

## Google Workspace

| Rule | Severity | What ordinary work sets it off |
| --- | --- | --- |
| `google_account_attacked`: Google warns that someone attacked an account | high | Google is wrong, or a user has an old mail program |
| `google_domain_wide_access`: Someone let an app read the data of every Google user | high | A new tool for backups or calendars |
| `google_mailbox_copied`: Someone copies the mail of a Google user | high | A legal request |
| `google_sso_changed`: Someone changed how users log in to Google Workspace | high | The company changes its identity provider or renews a certificate |
| `google_super_admin_made`: Someone made a super admin of Google Workspace | high | A new admin |
| `google_suspicious_login`: Google calls a login suspicious | high | A user travels |
| `google_two_step_off_for_all`: Google Workspace no longer asks for a second factor | high | An admin makes an exception for a group |
| `google_mail_forwarded_outside`: A Google user forwards all mail out of the company | medium | A user forwards mail to a private address |
| `google_many_files_downloaded`: One user downloaded 200 files from Google Drive in an hour | medium | A user copies a folder to a new computer |
| `google_many_failed_logins`: One address failed to log in to Google ten times | low | An office with one address on a Monday morning |
| `google_two_step_off_for_user`: A user of Google lost the second factor | low | A new phone |

## Linux

| Rule | Severity | What ordinary work sets it off |
| --- | --- | --- |
| `linux_second_root_user`: Someone added a second root user to a Linux machine | high | Almost nothing |
| `ssh_login_after_failures`: SSH login after many failures | high | A user who remembers the password at the sixth attempt |
| `linux_protection_stopped`: Someone stopped a log or a protection of a Linux machine | medium | An admin looks for the cause of a problem |
| `linux_admin_rights_given`: Someone let a Linux user act as root | low | Every new machine in a cloud |
| `linux_sudo_refused`: Someone without the right tried to act as root | low | A user who did not know it |
| `linux_user_added`: Someone added a user to a Linux machine | low | Every new machine, and the installation of some programs |
| `ssh_many_failed_logins`: One address failed to log in to a machine over SSH ten times | low | Every machine that the internet can reach |

## What is not certain

No rule was tried on logs of a real company. The names of all events are in the documentation or the source code, but the
documentation has no example with these fields:

- `aws_bucket_made_public`: `x-amz-acl`, and the group in a list of rights.
- `aws_bucket_protection_removed`: the four settings in a `PublicAccessBlockConfiguration`.
- `aws_firewall_opened`: `ipPermissions`.
- `aws_snapshot_made_public`: `createVolumePermission`, `launchPermission` and `valuesToAdd`.
- `aws_threat_detection_off`: `enable` of `UpdateDetector`. The other events of the rule need no field.
- `google_two_step_off_for_all`: that the new value is the text `false`.
