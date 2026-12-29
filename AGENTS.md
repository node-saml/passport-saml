# AGENTS.md

How we maintain this project, for any agent or person changing it. `README.md` documents how to use
the library.

`@node-saml/passport-saml` is the SAML 2.0 strategy for Passport. `@node-saml/node-saml` decides
whether a SAML message is trustworthy. This library decides what reaches that check, and what
happens with the result. A bug here becomes an authentication bypass in every application that uses
it.

SAML itself belongs in node-saml: signatures, decryption, message and option validation, and the
messages we send. Fix a defect there, not with a workaround here.

## Goals

People choose this library because they want something secure. Treat every change as
security-relevant. When goals conflict, this is the order:

1. **Secure.** The easy way to use the library is the secure way.
2. **Spec-compliant.** Behavior follows the SAML specifications, and the change cites them.
3. **Compatible, as semver defines it.** We are willing to break callers to remove a footgun, but
   only in a major. Rejecting input that was accepted only because of a bug is a fix, not a break,
   unless `README.md` says that input is accepted.

## This file

- **It wins over precedent.** The code carries years of contributions, and some predate these
  standards. An existing pattern that contradicts a rule here is a debt, not permission to copy it.
- **It holds direction, not notes.** Something true of one function, option, or bug belongs in the
  code it describes, as a short comment or a test. Don't add a rule here because of the change you
  are working on.
- **It changes only when the maintainer asks.**

## Working on a change

- The maintainer decides what gets worked on, opened, and merged. Verify that a problem is real
  before proposing work on it, and say what you verified and how.
- Read the implementation, tests, `README.md`, and public API involved before changing behavior.
  Don't infer behavior from a name or an issue description when the repository can answer.
- Keep a change to the problem it was asked to solve. Report other problems you find; don't fix them
  in the same change.
- Within that scope, be complete. Check `Strategy` and `MultiSamlStrategy`, the Redirect and POST
  bindings, and logouts that either side starts. Say in the pull request which ones the change
  reaches.
- Run `npm test && npm run lint` before calling work done. Report what you ran and what you didn't.
- Fill in the pull request template. Say what changes for existing callers, and whether that makes
  it a patch, minor, or major.
- Write a pull request or an issue for someone who was not there. Leave out how you got to the
  change, what you will do next, and notes for the maintainer.
- Don't edit what is generated: `lib/` by the build, and `CHANGELOG.md` from merged pull requests.

## Security

- **Use only what node-saml returns.** Never read who the user is, or anything else about the login
  or logout, from the raw message. Give the application the profile exactly as node-saml returned
  it. This is the most important rule here.
- **Pass on what arrived, unchanged.** Give node-saml an incoming message exactly as it arrived. For
  the Redirect binding, that is the original encoded query string. When node-saml returns a value,
  such as the signed `RelayState`, use that one. Read any other value from the place that the
  message's binding carries it, and from nowhere else.
- **Know what a signature covers.** A Redirect binding signature covers the message, `RelayState`,
  and `SigAlg` in the query string. A POST binding signature covers nothing outside the SAML
  message, so `RelayState` is not trusted there. Return it in the answer to a logout that the IdP
  started, but never act on it.
- **Reject ambiguity rather than resolving it.** When a request admits two readings, such as a
  message in both the query string and the body, refuse it. Don't pick one.
- **Read the request before application code can change it**, such as a verify function that is
  given `req`.
- **Fail closed.** A validation error, an error from a verify function, and a missing user never end
  in a successful login. Tell the IdP that a logout succeeded only if the user matches. Never make a
  check more permissive to get a test green or to ease a migration.
- **Answer every request exactly once**, and send every rejected promise to `error` or to the
  caller's callback. An unhandled rejection stops the application.
- **Keep providers apart.** `MultiSamlStrategy` never uses one provider's configuration or pending
  request IDs for another provider. Only the application can choose to share a cache between them.
- **Say why.** Reject with a specific error. It is how an integrator tells a misconfiguration from
  an attack.
- **Prove it.** An invariant that no test can fail is not an invariant. When you add or change one,
  add the test that catches its violation, and watch it fail first.

## Make the caller choose

A default that makes a security decision for the caller is a footgun: the caller lives with the
consequence and never learns there was a choice.

- **A security-relevant option has no default.** Leaving it out throws, naming the option. Where a
  default is unavoidable, it is the secure one.
- When requiring the choice would break existing callers, add the option now, warn when it is left
  out, and require it in the next major.
- Dangerous but legitimate behavior stays off until the caller asks for it by name.
- node-saml owns the SAML options, their defaults, and their validation. Don't repeat them here.
  Check an option here only when this library is what makes it wrong.
- Validate this library's own options as early as possible, including their types: a JavaScript
  caller can pass the string `"false"`.
- Document the choice in `README.md`, with the sensible values and their trade-offs. An option
  change that doesn't reach `README.md` isn't finished.

## Compatibility

Everything exported from `src/index.ts` is public API, including types and everything it re-exports
from node-saml. A new major of node-saml is a new major here. Adding a required option, renaming or
removing a field, and tightening a default are all breaking. So is dropping a Node version. Changes
confined to tests, CI, or `devDependencies` are not.

Documented behavior is part of the contract too, such as when each verify function is called and
which options `passport.authenticate()` accepts.

`engines` in `package.json` is the contract for Node versions. Shipped code has to work on the
oldest of them, and on both Express 4 and Express 5. Development tooling has to work on every
version CI runs.

An application can have any node-saml version that the range in `package.json` allows. When a change
needs a newer node-saml, raise the range in the same change.

Removing a deprecated API is part of the work, not a someday:

1. Make sure callers can move to the replacement within the current major.
2. Mark the old API `@deprecated`, naming the replacement and the reason in one line.
3. Show the migration in `README.md`, in code.
4. Keep it working and tested until the next major, then remove it.

## Tests

Tests protect durable, observable behavior: what the strategy accepts, rejects, and sends, and what
it gives the application. Add one whenever a change alters any of these.

- Test through the public API, with a configuration and input a real caller could have. Let
  node-saml validate a message signed with a test key, and check how the request is answered. A stub
  accepts anything, so use one only when the real thing is not practical.
- For a bug fix, watch the regression test fail _for the reported reason_ before applying the fix. A
  test that fails for another reason proves nothing.
- Assert the specific rejection, not just that something was rejected.
- Don't share mutable state between tests. They run in random order.
- Don't write tests to raise coverage or to check deprecation warnings. Uncovered code is either
  inadequately tested behavior or unnecessary; find out which.

## Code and comments

Tooling owns style: strict TypeScript, ESLint, and Prettier. Don't hand-format or work around a
rule.

Code describes itself. Name things well and keep functions small, so that the _what_ and the _how_
don't need prose that goes stale.

- Comment only what the code cannot say: why it is done, or what would break if it were done the
  obvious way. Keep it to a line or two, next to the code it is about.
- Comment on a hazard only when a test can't practically catch it.
- Don't narrate history. That belongs in the commit message and the pull request.
- Cite the SAML specification where the code implements it, by section and URL; don't quote it. Link
  an issue only for an edge case that someone might otherwise "fix".
- In tests, the `it()` name is usually the whole comment.
- Write `README.md`, `SECURITY.md`, the templates, pull requests, issues, and comments on them for
  readers whose first language is not English. Use short, active sentences with one idea each, and
  one term for each concept. Don't use idioms or contractions there.
- `/** */` is for exported API, and documents its contract: parameters, results, what throws, and
  what is deprecated.
