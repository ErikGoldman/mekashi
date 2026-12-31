# Handoff: Console

## What works

- The stage that sends each alert to every enabled channel, and a function to try a channel.
- The adapter for webhooks, in `adapters/crates/webhooks`. It works the same on every cloud.
- A function that takes a person's verdict about a case. It refuses one if the case has new signals, so that the person looks
  again.
- People sign in, in the crate `sign-in`. They have an account of this system with a password, or come from a provider that
  speaks OpenID Connect. The rest of the system gets only the name of the person. The local page uses it, and the history
  names who changed a setting, a rule or an account, gave a verdict, gave up a log, or promoted a parser.
- The local page adds, tries and disables channels. It also is a channel itself, so that you see what one receives.

## Known limits

- **Every analyst sees everything.** There is no role that sees only some sources or cases.
- **Nothing notes who rejected a parser that AI wrote.** Only the acceptance names a person.
- **No real identity provider was tried.** The tests have one on this machine that signs real tokens and makes mistakes.
- **A stranger can keep a new browser of a person waiting** by trying wrong passwords all the time. Browsers in which the
  person has signed in before are not affected, and a link to a new password works everywhere.
- **Without SCIM, somebody whom a provider removes can stay for up to an hour**, or 130 minutes if it does not answer. Some
  providers go on accepting a token for a while if somebody only loses this one application and not the whole account. Try
  that with yours.
- **With SCIM, somebody who signed in before the provider first told us about them** is found only at the next hourly question.
- **SCIM was never tried with a real provider.** The tests send messages as Okta and Microsoft document them. It has no search
  other than for one exact value, no bulk changes, and no sorting. A group can have 5,000 people.
- **The history of the settings does not show what came over SCIM.** The provider has a log of it.
- **Microsoft leaves out the groups of somebody who is in more than 200.** Let it send only the groups of this application.
- **An account with a password knows nothing of a provider.** Somebody could make one for themselves before they leave. The
  history of the settings shows who added each account.
- **A page that stays open keeps its session in use**, because it asks for news all the time. It ends after 12 hours.
- **On one machine, every program at the same address shares cookies**, whatever its port. A server that you do not trust
  must not run beside the local page.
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
| A console on AWS | A server that calls `sign_in::protect` around its routes, with a public address under HTTPS, rights to the table and to the secrets, a way to write a secret, and a limit on requests for each address in front of it. `SignIn::rescue` can print the first link there. The image has the programs V38 and V39 already |
| Signing in with a hardware key, or a second factor for passwords | A decision. Most identity providers have it |
| The API and the web interface for customers. `local/` has only a tool for developers | Mostly the stages that they show |
