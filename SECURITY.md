# Security policy

## Supported versions

We fix only the latest major version. If you need a fix in an older version, open a pull request
that backports it after the fix is public.

## Reporting a vulnerability

Do not open a public issue or pull request. Find the library that has the problem, and report it
privately to that project only:

- [passport-saml](https://github.com/node-saml/passport-saml/security/advisories/new): how the
  strategy handles a request, a user, a session, or its own options.
- [node-saml](https://github.com/node-saml/node-saml/security/advisories/new): how a SAML message is
  created, read, or validated.
- [xml-crypto](https://github.com/node-saml/xml-crypto/security/advisories/new): how an XML
  signature is created or checked.
- Any other library: follow the security policy of that project. It is best to fix a problem in the
  library that has it, because then everyone who uses that library gets the fix.

Keep the report short. Describe one vulnerability in each report, and include:

- the versions of the libraries that you tested (test the latest releases first)
- the smallest code, options, and request that show the problem
- what an attacker gains, and what they need first, such as a message with a valid signature

Run the code yourself before you send the report. Use a test account and test keys. Do not send
private keys, personal data, or the SAML message of a real user.

## Denial of service

Report it privately if a few small requests can crash or hang the server, even if they need a message
with a valid signature. Open a public issue for any other performance problem. Your application must
limit the size and rate of requests.
