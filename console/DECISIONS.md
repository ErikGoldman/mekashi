# Console: decisions

## Alerts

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

## People

- **There are two roles.** An analyst looks at everything, searches, and gives verdicts. An admin also changes things. The spec
  asks for role checks, but names no role. V38 decides about each request.
- **A new route that changes something is for admins**, unless somebody puts it into the list for analysts. A test goes through
  all routes.
- **Nobody can take the role of an admin from themselves**, or disable their own account. So there is always an admin left,
  unless a provider removes them. Then `rescue` helps.
- **The settings of a provider say who comes in, and as what**: addresses, domains, or groups. If several fit, the highest role
  counts. The groups stay at the provider, and what a role may do stays here.
- **The rest of the system never learns how somebody signed in.** A provider returns an account, and a handler gets a `Person`
  with a name. A new kind of provider implements `FormProvider`, like LDAP would, or `ElsewhereProvider`, like SAML would.
- **`protect` wraps the whole router**, so a new route needs a session unless somebody puts it outside on purpose. Outside are the
  sign-in, the intake for logs with its own tokens, and the place where the local pipeline posts alerts to itself.
- **A name never changes and is never used again**, because the history names people by it. So an account can be disabled, but
  not deleted.
- **There is no default password.** While no account exists, the server prints a link that makes the first one. Whoever can
  read what the server prints could change its data anyway. `rescue` does the same if nobody can sign in any more.
- **Nobody ever knows the password of another person.** A new account gets a link that works once, for a day.
- **An account signs in with a password or at one provider, never both.** Otherwise a password would still work after an
  organization has closed the account at its provider.
- **An identity is the issuer and its subject.** An address only decides whether somebody may get a new account. If it is the
  name of another account already, the sign-in is refused and nothing is linked.
- **An address counts only if the provider says that it checked it.** Microsoft never says so. For the issuer of one's own
  organization a person can choose to trust it, and that organization then decides who has which address.
- **An organization removes people at its provider, and that counts here.** After an hour the server asks the provider again,
  with the refresh token that it gave at the sign-in. If the provider refuses, the session is over. If it sends other groups,
  those count from now on. V38 decides.
  - *Not with each request:* it asks once in an hour for each browser that is in use.
  - *A provider that does not answer* lets nobody stay for more than 130 minutes. The same holds for one that gives no refresh
    token. Ending everything at once would lock people out of the SIEM whenever the provider is down.
  - *The database has the token only encrypted*, with a key that only the cookie of the person can make.
- **With SCIM a provider can also tell us itself, and that counts at once.** The hourly question stays, because a message can get
  lost and some providers send none.
  - *Whom the provider never told us about* gets in by the sign-in alone. Otherwise everybody would be out from the moment
    that somebody turns SCIM on until the provider has sent all people, which can take an hour.
  - *Whoever was deleted there* stays noted as gone, so that a sign-in that still works does not bring them back.
  - *A person is found by the address*, because the sign-in and SCIM often have different IDs for the same person.
  - *Only what decides who comes in is kept*: names of accounts, addresses, whether they are active, and groups.
  - *Groups can come with the sign-in, with SCIM, or both.* If both, each group counts. Then losing a group counts within an hour.
    Leave the field for the sign-in empty to have it count at once.
  - *Turning SCIM off forgets everything that came with it*, because nobody knows what changed until it is on again. A new
    token keeps it.
- **Our own settings of who may come in count at once**, for every request and every sign-in.
- **Ten passwords in 15 minutes** can be tried for a name, and a browser in which that person has signed in has a count of its
  own. The count comes before the check. An unknown name gets the same answer after the same work.
- **Passwords have at least 12 characters** and no other rules. They are kept as Argon2id with the costs that OWASP advises.
- **The database has only hashes** of sessions and codes. A fast hash is enough for them, because they are random.
- **The cookie is `SameSite=Lax`, not `Strict`**, because people come back from a provider, or with a link in an alert. So every
  request that can change something must also have the `Origin` of our page. V38 decides that.
- **Without encryption the page works only on the own machine.** Everywhere else the address must start with `https://`.
- **If a program fails, nobody gets in.** This is the only place where the choice is not to go on, because no log waits for it.
- **The audit log has every change of a setting, every account, and what a provider changes over SCIM.** It also has who signed in and out, and wrong
  passwords. The log of a sign-in comes before it, so that nobody gets in unnoticed.
- **A wrong name is not in the log**, because people sometimes enter their password there.
- **What happens at a provider is not in it**: somebody who fails at a provider such as Okta is in the log of that provider. Addresses of
  browsers, and what people search for, are not in it yet.
- **After ten wrong passwords for a name, further tries are not in it.** The ten before tell enough.
