# Console: decisions

- **The proved program `core/alerter` runs the stage that sends alerts.** Rust carries out its steps.
  `core/PROPERTIES.md` has what is proved.
- **Each channel leaves a receipt for each alert.** If one channel fails, the alert comes again, and the channels with
  a receipt are left out. A receipt stays for 30 days, which is longer than a queue keeps a message.
- **An alert that no channel can get becomes a dead letter.** That is also so if no channel is enabled.
- **A channel that was enabled after an alert went out does not get that alert.**
- **Placeholders are replaced in the parsed JSON**, once, and only inside text values. The text of an alert can come from
  an attacker, and it cannot change the structure or bring in another placeholder.
- **The text can still mean something to the receiver.** Slack turns `<https://...|text>` and `<!channel>` into links and
  mentions. So the example payload uses `plain_text`, and nobody should change that to `mrkdwn`.
- **An address must start with `https://`**, unless it is this machine. Redirects are not followed, because a person chose
  the address and not where it leads.
- **No error or log names an address**, because whoever has it can post to the channel.
- **Alerts are sent one at a time**, so that a channel that does not answer holds up only that alert.
