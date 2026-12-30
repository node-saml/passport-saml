# Security policy

## Supported versions

We fix only the latest major version. If you need a fix in an older version, open a pull request
that backports it after the fix is public.

## Reporting a vulnerability

Do not open a public issue or pull request. Report it privately to the correct project:

- [Report it to node-saml](https://github.com/node-saml/node-saml/security/advisories/new) if the
  problem is in how node-saml creates, reads, or validates a SAML message.
- [Report it to passport-saml](https://github.com/node-saml/passport-saml/security/advisories/new)
  if the problem is in how the strategy handles a request, a user, a session, or its own options.

If you are not sure, report it to passport-saml. Do not report it to both.

Keep the report short. Describe one vulnerability in each report, and include:

- the versions of `@node-saml/passport-saml` and `@node-saml/node-saml` that you tested (test the
  latest releases first)
- the smallest code, options, and request that show the problem
- what an attacker gains, and what they need first, such as a message with a valid signature

Run the code yourself before you send the report. Use a test account and test keys. Do not send
private keys, personal data, or the SAML message of a real user.

## Denial of service

Report it privately only if a few small requests, without a valid signature, can crash or hang the
server. Open a public issue for any other denial of service, such as a request that is slow or uses
too much memory. Your application must limit the size and rate of requests.
