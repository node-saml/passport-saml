# Security policy

## Supported versions

We fix only the latest major version. If you need a fix in an older version, open a pull request
that backports it after the fix is public.

## Reporting a vulnerability

Do not open a public issue or pull request. Report it privately to the correct project:

- [Report it to node-saml](https://github.com/node-saml/node-saml/security/advisories/new) if the
  problem is in how a SAML message is created, read, or validated.
- [Report it to passport-saml](https://github.com/node-saml/passport-saml/security/advisories/new)
  if the problem is in how the strategy handles a request, a user, a session, or the options of a
  provider.

Keep the report short. Describe one vulnerability in each report, and include:

- the version of each package that you tested (test the latest release first)
- the smallest code, options, and request that show the problem, after you run them yourself
- what an attacker gains, and what they need first, such as a message with a valid signature

Remove private keys and personal data.

## Denial of service

Report it privately only if a few small requests, without a valid signature, can crash or hang the
server. Open a normal issue for anything else that is slow or uses too much memory. Your application
must limit the size and rate of requests.
