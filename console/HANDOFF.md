# Handoff: Console

## What works

- The stage that sends each alert to every enabled channel, and a function to try a channel.
- The adapter for webhooks, in `adapters/crates/webhooks`. It works the same on every cloud.
- A function that takes a person's verdict about a case. It refuses one if the case has new signals, so that the person looks
  again.
- The local page adds, tries and disables channels. It also is a channel itself, so that you see what one receives.

## Known limits

- **Nobody checks who gives a verdict.** The local page has no sign-in and calls everybody "whoever uses this page".
- **A channel that never answers slows down all alerts**, by its time limit for each try. Disable it.
- **Whoever may add a channel can make the server post to any HTTPS address**, also inside its own network. The answer is
  never shown, only its status. A deployment should give this stage a network that reaches nothing private.
- **A damaged record of a channel stops all alerts**, and they become dead letters. Skipping the channel would hide that.
- **An alert that is under way when a channel is disabled** can still reach it once.

## What does not exist yet

| Missing | Waits for |
| --- | --- |
| TODO (v2): a channel that chooses its alerts, for example by severity | Nothing |
| A payload that a model writes | The model gateway (E) |
| Deleting or changing a channel | The real API and web interface |
| The API and the web interface for customers. `local/` has only a tool for developers | Mostly the stages that they show |
