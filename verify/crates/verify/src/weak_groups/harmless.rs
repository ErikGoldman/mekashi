//! Normal work explains each of these.

use super::Story;

pub(super) const STORIES: [Story; 50] = [
    Story {
        name: "One wrong password",
        why: "One failure is a typing mistake.",
        about: "user alice",
        signals: &["09:02 low cloudtrail aws_console_login_failed 1 + ip 10.0.1.12"],
    },
    Story {
        name: "Two wrong passwords in the morning",
        why: "Two failures from an address inside, and nothing after them.",
        about: "user bob",
        signals: &["08:58 low cloudtrail aws_console_login_failed 2 + ip 10.0.1.14"],
    },
    Story {
        name: "Wrong password in the morning and after lunch",
        why: "Two single mistakes, hours apart, from the same place inside.",
        about: "user carol",
        signals: &[
            "08:47 low cloudtrail aws_console_login_failed 1 + ip 10.0.1.15",
            "13:04 low cloudtrail aws_console_login_failed 1 + ip 10.0.1.15",
        ],
    },
    Story {
        name: "New browser version",
        why: "An update is no security problem.",
        about: "user dave",
        signals: &["10:12 informational google_workspace browser_updated 1"],
    },
    Story {
        name: "New phone",
        why: "Somebody enrolls a phone at work and installs an update.",
        about: "user alice",
        signals: &[
            "11:03 informational google_workspace new_device_enrolled 1 + ip 10.0.1.12",
            "11:20 informational google_workspace browser_updated 1",
        ],
    },
    Story {
        name: "Planned password change",
        why: "The password changed because the policy asked for it.",
        about: "user bob",
        signals: &[
            "09:30 informational google_workspace password_changed_by_policy 1 + ip 10.0.1.14",
        ],
    },
    Story {
        name: "Planned password change and one mistake",
        why: "After a new password people type the old one once.",
        about: "user carol",
        signals: &[
            "09:31 informational google_workspace password_changed_by_policy 1 + ip 10.0.1.15",
            "09:40 low google_workspace google_single_failed_login 1 + ip 10.0.1.15",
        ],
    },
    Story {
        name: "Calendar shared inside",
        why: "Sharing a calendar with colleagues is normal work.",
        about: "user dave",
        signals: &["14:10 informational google_workspace calendar_shared_inside 1"],
    },
    Story {
        name: "Files shared inside",
        why: "All of it stays in the company.",
        about: "user alice",
        signals: &[
            "10:44 informational google_workspace file_shared_inside 3",
            "15:20 informational google_workspace file_shared_inside 1",
        ],
    },
    Story {
        name: "Scanner of the security team",
        why: "The scan comes from the company's own scanner, and nobody logged in.",
        about: "ip 10.0.9.9",
        signals: &[
            "02:00 informational syslog approved_scanner_ran 1 + hostname web-1",
            "02:01 medium syslog internal_port_scan 2 + hostname web-1, hostname web-2",
            "02:10 informational syslog approved_scanner_ran 1 + hostname web-2",
        ],
    },
    Story {
        name: "Certificate renewed",
        why: "Certificates are renewed by a program every few weeks.",
        about: "hostname web-1",
        signals: &["03:00 informational syslog certificate_renewed 1"],
    },
    Story {
        name: "Updates installed",
        why: "The update program restarted the machine at its usual time. That is why its logs stopped for a while.",
        about: "hostname web-2",
        signals: &[
            "04:00 informational syslog package_updated_by_schedule 12",
            "04:06 informational syslog restart_after_updates 1",
            "04:07 medium syslog nothing_arrives 0",
        ],
    },
    Story {
        name: "Updates on a database server",
        why: "Updates and a restart in the planned time, and nothing else.",
        about: "hostname db-1",
        signals: &[
            "04:30 informational syslog package_updated_by_schedule 8",
            "04:35 informational syslog restart_after_updates 1",
            "04:36 informational syslog service_started_after_restart 6",
        ],
    },
    Story {
        name: "Disk nearly full",
        why: "It needs a person who frees space, but it is no attack.",
        about: "hostname db-1",
        signals: &["12:15 low syslog disk_nearly_full 1"],
    },
    Story {
        name: "Disk full twice",
        why: "An operations problem. The logs stopped because the disk was full.",
        about: "hostname web-3",
        signals: &[
            "07:15 low syslog disk_nearly_full 1",
            "19:15 low syslog disk_nearly_full 1",
            "19:50 medium syslog nothing_arrives 0",
        ],
    },
    Story {
        name: "Clock corrected",
        why: "The time service does that by itself.",
        about: "hostname web-1",
        signals: &["06:01 informational syslog clock_corrected 1"],
    },
    Story {
        name: "Old password of a printer",
        why: "A printer tries its old password after a planned change. It cannot learn a new one.",
        about: "hostname printer-2",
        signals: &[
            "09:35 informational syslog password_changed_by_policy 1 + user scan-to-mail",
            "09:50 low syslog service_with_expired_password 1 + user scan-to-mail",
        ],
    },
    Story {
        name: "Backup ran",
        why: "The backup account read everything because it made its usual copy on time.",
        about: "user backup-service",
        signals: &[
            "01:00 informational cloudtrail aws_scheduled_backup_completed 1",
            "01:00 medium cloudtrail aws_many_objects_read 900",
        ],
    },
    Story {
        name: "Backup ran again",
        why: "One copy failed, and the next try worked. No data went anywhere else.",
        about: "user backup-service",
        signals: &[
            "01:00 low cloudtrail aws_scheduled_backup_failed 1",
            "02:00 informational cloudtrail aws_scheduled_backup_completed 1",
        ],
    },
    Story {
        name: "Old backups expired",
        why: "The rule says that they were older than the policy keeps them. That is why many went away at once.",
        about: "user backup-service",
        signals: &[
            "01:30 informational cloudtrail aws_backup_expired_by_policy 7",
            "01:31 medium cloudtrail aws_many_backups_deleted 7",
        ],
    },
    Story {
        name: "Autoscaling",
        why: "Many machines started because of the traffic, and they stopped in the evening.",
        about: "user autoscaling-service",
        signals: &[
            "12:00 informational cloudtrail aws_autoscaling_started_machines 4",
            "12:01 medium cloudtrail aws_many_machines_started 40",
            "20:00 informational cloudtrail aws_autoscaling_stopped_machines 4",
        ],
    },
    Story {
        name: "Planned deployment",
        why: "The usual release from the usual place. Replacing code is what a release does.",
        about: "user build-bot",
        signals: &[
            "10:00 informational cloudtrail aws_deployment_by_pipeline 1 + ip 10.0.2.8",
            "10:01 medium cloudtrail aws_function_code_replaced 1 + ip 10.0.2.8",
        ],
    },
    Story {
        name: "Two planned deployments",
        why: "A second release, and the pipeline took the first one back. All of it replaced code from the usual place.",
        about: "user build-bot",
        signals: &[
            "10:00 informational cloudtrail aws_deployment_by_pipeline 1 + ip 10.0.2.8",
            "10:01 medium cloudtrail aws_function_code_replaced 3 + ip 10.0.2.8",
            "11:20 informational cloudtrail aws_deployment_rolled_back_by_pipeline 1 + ip 10.0.2.8",
            "11:50 informational cloudtrail aws_deployment_by_pipeline 1 + ip 10.0.2.8",
        ],
    },
    Story {
        name: "Tag missing",
        why: "A missing label is a question of order, not of security.",
        about: "resource test-bucket-7",
        signals: &["13:33 informational cloudtrail aws_resource_without_owner_tag 1"],
    },
    Story {
        name: "Cost note",
        why: "A machine is larger than needed. That costs money and nothing else.",
        about: "user carol",
        signals: &["09:10 informational cloudtrail aws_machine_larger_than_needed 1"],
    },
    Story {
        name: "Request limit reached",
        why: "A report asked too fast and was told to wait.",
        about: "user report-service",
        signals: &["06:20 low cloudtrail aws_requests_throttled 30 + ip 10.0.2.20"],
    },
    Story {
        name: "Request limit reached every hour",
        why: "The same report is too fast each hour, from the same place inside.",
        about: "user report-service",
        signals: &[
            "06:20 low cloudtrail aws_requests_throttled 30 + ip 10.0.2.20",
            "07:20 low cloudtrail aws_requests_throttled 28 + ip 10.0.2.20",
            "08:20 low cloudtrail aws_requests_throttled 31 + ip 10.0.2.20",
        ],
    },
    Story {
        name: "Blocked guest on the wireless network",
        why: "A guest typed the wrong code, and the network said no.",
        about: "ip 10.0.50.3",
        signals: &["14:02 informational syslog guest_wifi_code_wrong 2"],
    },
    Story {
        name: "Spam caught",
        why: "The mail filter kept the message away, and nobody opened it.",
        about: "user dave",
        signals: &["07:55 informational google_workspace google_spam_quarantined 5"],
    },
    Story {
        name: "Spam caught for several days in one",
        why: "The filter works, and no one saw the messages.",
        about: "user alice",
        signals: &[
            "07:55 informational google_workspace google_spam_quarantined 5",
            "12:40 informational google_workspace google_spam_quarantined 9",
            "17:10 informational google_workspace google_spam_quarantined 3",
        ],
    },
    Story {
        name: "Video call from home",
        why: "A known device at a known place outside the office.",
        about: "user bob",
        signals: &[
            "08:15 informational google_workspace google_login_from_known_device 1 + ip 203.0.113.140",
        ],
    },
    Story {
        name: "Working from home with one mistake",
        why: "A known device, one typing mistake, and then a normal login.",
        about: "user carol",
        signals: &[
            "08:14 low google_workspace google_single_failed_login 1 + ip 203.0.113.141",
            "08:15 informational google_workspace google_login_from_known_device 1 + ip 203.0.113.141",
        ],
    },
    Story {
        name: "New colleague",
        why: "The staff system made the account, and the new person enrolled a laptop at work.",
        about: "user dave",
        signals: &[
            "09:00 informational google_workspace account_created_by_staff_system 1",
            "09:45 informational google_workspace new_device_enrolled 1 + ip 10.0.1.40",
        ],
    },
    Story {
        name: "Colleague leaves",
        why: "The staff system closed the account on time, and nobody used it after that.",
        about: "user former.colleague",
        signals: &["17:00 informational google_workspace account_closed_by_staff_system 1"],
    },
    Story {
        name: "Test alarm",
        why: "The rule exists only to test the alarm, and it ran on the test machine.",
        about: "hostname siem-test",
        signals: &[
            "10:00 low syslog detection_self_test 1",
            "10:01 medium syslog detection_self_test 1",
        ],
    },
    Story {
        name: "Test alarm every morning",
        why: "The daily tests of detection ran on the test machine.",
        about: "hostname siem-test",
        signals: &[
            "06:00 low syslog detection_self_test 1",
            "07:00 low syslog detection_self_test 1",
        ],
    },
    Story {
        name: "Web robots",
        why: "A search engine read the public pages.",
        about: "hostname web-1",
        signals: &["05:15 informational syslog known_search_robot 340"],
    },
    Story {
        name: "Pages not found",
        why: "An old link leads to a page that is gone. Nobody tried anything else.",
        about: "hostname web-2",
        signals: &["11:11 informational syslog many_pages_not_found 60"],
    },
    Story {
        name: "Service restarted by its watchdog",
        why: "The program ended and was started again by the machine itself.",
        about: "hostname web-3",
        signals: &["16:20 low syslog service_restarted_by_watchdog 1"],
    },
    Story {
        name: "Memory used up",
        why: "A program needed too much memory, was ended and started again.",
        about: "hostname web-1",
        signals: &[
            "16:18 low syslog program_ended_for_lack_of_memory 1",
            "16:19 low syslog service_restarted_by_watchdog 1",
        ],
    },
    Story {
        name: "Slow answers",
        why: "Slow queries are for the owners of the database.",
        about: "hostname db-1",
        signals: &["15:00 informational syslog slow_database_query 44"],
    },
    Story {
        name: "More logs in a sale",
        why: "More logs come together with many more visitors, and nothing else is strange.",
        about: "source web_shop",
        signals: &[
            "18:00 informational web_shop more_visitors_than_usual 1",
            "18:05 low web_shop more_logs_than_usual 1",
            "18:10 medium web_shop volume_surge 0",
        ],
    },
    Story {
        name: "Address of the office",
        why: "The whole office shares this address, and three people made one mistake each.",
        about: "ip 10.0.0.1",
        signals: &[
            "08:50 low google_workspace google_single_failed_login 1 + user alice",
            "09:05 low google_workspace google_single_failed_login 1 + user bob",
            "09:20 low google_workspace google_single_failed_login 1 + user carol",
        ],
    },
    Story {
        name: "Company network reconnects",
        why: "The connection to the company network was lost and came back on a known device.",
        about: "user alice",
        signals: &["13:00 informational syslog vpn_reconnected_known_device 3"],
    },
    Story {
        name: "Screen locked for too long",
        why: "The session ended by itself, as the policy says.",
        about: "user bob",
        signals: &["18:30 informational google_workspace session_ended_by_policy 1"],
    },
    Story {
        name: "Report exported by finance",
        why: "The many files are the monthly report, from the usual place, at the usual time.",
        about: "user finance-reports",
        signals: &[
            "07:00 informational google_workspace scheduled_report_exported 1 + ip 10.0.2.21",
            "07:01 medium google_workspace google_many_files_downloaded 320 + ip 10.0.2.21",
        ],
    },
    Story {
        name: "Licence runs out",
        why: "Somebody has to renew a licence.",
        about: "hostname web-2",
        signals: &["09:00 informational syslog licence_expires_soon 1"],
    },
    Story {
        name: "Key replaced on schedule",
        why: "The program that replaces keys made a new one and removed the old one.",
        about: "user build-bot",
        signals: &[
            "05:00 informational cloudtrail aws_key_rotated_by_schedule 1",
            "05:00 low cloudtrail aws_access_key_created 1",
            "05:01 informational cloudtrail aws_old_key_removed_by_schedule 1",
        ],
    },
    Story {
        name: "Encryption key turned on schedule",
        why: "AWS replaces the key material each year by itself.",
        about: "resource payments-key",
        signals: &["00:30 informational cloudtrail aws_kms_key_rotated_by_schedule 1"],
    },
    Story {
        name: "Cable pulled out",
        why: "The logs stopped because a port went down, and it came back while people were in the office.",
        about: "hostname switch-3",
        signals: &[
            "10:41 low syslog network_port_down 1",
            "10:42 medium syslog nothing_arrives 0",
            "10:43 informational syslog network_port_up 1",
        ],
    },
];
