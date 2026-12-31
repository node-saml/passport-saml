# Passport-SAML

[![Build Status](https://github.com/node-saml/passport-saml/actions/workflows/workflow.yml/badge.svg?branch=master)](https://github.com/node-saml/passport-saml/actions/workflows/workflow.yml)
[![CodeQL](https://github.com/node-saml/passport-saml/actions/workflows/codeql-analysis.yml/badge.svg?branch=master)](https://github.com/node-saml/passport-saml/actions/workflows/codeql-analysis.yml)
[![npm version](https://badge.fury.io/js/@node-saml%2Fpassport-saml.svg)](https://badge.fury.io/js/@node-saml%2Fpassport-saml)
[![Node.js version](https://img.shields.io/node/v/@node-saml/passport-saml)](#node-support-policy)
[![License: MIT](https://img.shields.io/npm/l/@node-saml/passport-saml)](LICENSE)
[![code style: prettier](https://img.shields.io/badge/code_style-prettier-ff69b4.svg?style=flat-square)](https://github.com/prettier/prettier)
[![codecov](https://codecov.io/gh/node-saml/passport-saml/branch/master/graph/badge.svg?token=2JJrPZN29A)](https://codecov.io/gh/node-saml/passport-saml)
[![DeepScan grade](https://deepscan.io/api/teams/17569/projects/20922/branches/586238/badge/grade.svg)](https://deepscan.io/dashboard#view=project&tid=17569&pid=20922&bid=586238)
[![GitHub Sponsors](https://img.shields.io/github/sponsors/cjbarth)](https://github.com/sponsors/cjbarth)

[![NPM](https://nodei.co/npm/@node-saml/passport-saml.png?downloads=true&downloadRank=true&stars=true)](https://www.npmjs.com/package/@node-saml/passport-saml)

Passport-SAML is a [SAML 2.0](https://en.wikipedia.org/wiki/SAML_2.0) strategy for
[Passport](https://www.passportjs.org/), the authentication library for Node.js. Your application is
the service provider (SP). Passport-SAML sends users to your identity provider (IdP) to log in, and
validates the response that the IdP sends back. It uses [Node-SAML][node-saml] to create and
validate the SAML messages.

Passport-SAML has been tested with these identity providers: OneLogin, Okta, Shibboleth, providers
based on [SimpleSAMLphp](https://simplesamlphp.org/), and
[Active Directory Federation Services](#usage-with-active-directory-federation-services) (ADFS).

- [Sponsors](#sponsors)
- [Installation](#installation)
- [Usage](#usage)
  - [Create a strategy](#create-a-strategy)
  - [Start a login](#start-a-login)
  - [Handle the login response](#handle-the-login-response)
  - [Return users to where they started with `RelayState`](#return-users-to-where-they-started-with-relaystate)
  - [Single logout (SLO)](#single-logout-slo)
  - [Service provider metadata](#service-provider-metadata)
- [Multiple identity providers](#multiple-identity-providers)
- [Config parameter details](#config-parameter-details)
- [Usage with Active Directory Federation Services](#usage-with-active-directory-federation-services)
- [Node support policy](#node-support-policy)
- [Contributing](#contributing)
- [Project history](#project-history)
- [Changelog](#changelog)

## Sponsors

![workos](https://github.com/workos.png?size=30) [workos](https://github.com/workos)

## Installation

```shell
npm install @node-saml/passport-saml
```

The package includes its TypeScript types. It also exports everything from Node-SAML, so you do not
have to install `@node-saml/node-saml`. See the [Node support policy](#node-support-policy) for the
supported versions of Node.

## Usage

The examples need an [Express](https://expressjs.com/) application, `app`, that uses Passport with
sessions. They use ES modules. Save them as `.mjs` files, or set `"type": "module"` in
`package.json`. With CommonJS, use `require()` with the same names.

In the examples, `https://sp.example.com` is your site, and `https://idp.example.com` is the IdP.

### Create a strategy

First, register your site with the IdP. Most IdPs accept the [metadata](#service-provider-metadata)
that Passport-SAML generates. You need these values from the IdP:

- its single sign-on URL, for `entryPoint`
- its signing certificate, for `idpCert`
- its entity ID, for `idpIssuer`

```javascript
import { readFileSync } from "node:fs";
import passport from "passport";
import { Strategy as SamlStrategy } from "@node-saml/passport-saml";

const samlStrategy = new SamlStrategy(
  {
    callbackUrl: "https://sp.example.com/login/callback",
    entryPoint: "https://idp.example.com/sso",
    issuer: "https://sp.example.com/metadata", // the entity ID of your site
    idpCert: readFileSync("./idp-signing-cert.pem", "utf-8"),
    idpIssuer: "https://idp.example.com/metadata", // the entity ID of the IdP
    allowUnsignedRedirectLogout: false,
    validateInResponseTo: "always", // accept only a response to a request that this app sent
    rejectReplayedAssertions: true, // accept each assertion only once
  },
  verifyLogin,
  verifyLogout,
);

passport.use(samlStrategy);

// Return the user that the IdP authenticated
async function verifyLogin(profile, done) {
  try {
    done(null, await findUserByEmail(profile.email));
  } catch (err) {
    done(err);
  }
}

// Return the user that the IdP is logging out
async function verifyLogout(profile, done) {
  try {
    done(null, await findUserByNameID(profile.nameID));
  } catch (err) {
    done(err);
  }
}
```

The strategy needs two verify functions. Replace `findUserByEmail()` and `findUserByNameID()` with
your own functions that find a user.

- **The login verify function** receives a `profile` with the `nameID` and the attributes from the
  SAML assertion. `profile.email` comes from an `email` or `mail` attribute, if the IdP sends one.
  Call `done(null, user)` to log the user in. If there is no user, the login fails. Call `done(err)`
  to report an error.
- **The logout verify function** runs when the IdP starts a logout. Its `profile` has the `nameID`
  of the user, but no attributes. See [Single logout](#single-logout-slo).

Node-SAML describes [the profile][profile] and [all SAML options][node-saml-config]. Set these four
options for every IdP, because each of them is a security decision:

- **`idpIssuer`:** Passport-SAML rejects a message from another issuer. To turn off this check, set
  it to `false`. Some IdPs sign for more than one issuer with the same key. Without this check,
  Passport-SAML accepts a message from any of them.
- **`validateInResponseTo`:** `"always"` accepts only a response to a request that your application
  sent. So it rejects a login that the IdP starts. If you need such logins, see the [other
  values][in-response-to].
- **`rejectReplayedAssertions`:** `true` accepts each assertion only once.
- **`allowUnsignedRedirectLogout`:** `false` rejects an unsigned logout message. See
  [Unsigned logout messages](#unsigned-logout-messages).

If you do not set one of the first three, Node-SAML logs a warning. Its next major version requires
`idpIssuer` and `validateInResponseTo`, and rejects a replayed assertion by default.

`validateInResponseTo` and `rejectReplayedAssertions` keep IDs in a `cacheProvider`. By default, it
uses the memory of the process. If more than one process handles your logins and logouts, set a
[shared one][cache-provider].

### Start a login

On the route that starts a login, call `passport.authenticate()` with the strategy name `saml`. It
sends the browser to the `entryPoint` of the IdP:

```javascript
app.get("/login", passport.authenticate("saml"));
```

With `authnRequestBinding: "HTTP-POST"`, it sends a form instead of a redirect. The browser then
posts the form to `entryPoint`.

### Handle the login response

The IdP posts its response to `callbackUrl` as a form. Add a route for that path. The route must
parse the body of the form before it calls `passport.authenticate()`. Express 4.16 and later,
including Express 5, contain `express.urlencoded()` for this.

```javascript
app.post(
  "/login/callback",
  express.urlencoded({ extended: false }),
  passport.authenticate("saml", { failureRedirect: "/" }),
  (req, res) => {
    res.redirect("/");
  },
);
```

If Passport-SAML rejects a response, the error says which check failed. See
[Troubleshooting][troubleshooting] in the Node-SAML documentation.

### Return users to where they started with `RelayState`

`RelayState` is a short value that you send to the IdP with a SAML request. The IdP returns it,
unchanged, with its response. Use it to return users to the page that they asked for before they had
to log in.

To send a `RelayState`, put it in the query string or the form body of the request that starts the
login. You do not have to change the `/login` route above:

```javascript
// When a page needs a logged-in user, send them to log in and remember where they were going
res.redirect(`/login?RelayState=${encodeURIComponent(req.originalUrl)}`);
```

The IdP posts the value to your callback URL with the `SAMLResponse`. You can read it from
`req.body.RelayState`.

**Treat `RelayState` as untrusted input.** The signature of the response does not cover it, so
anyone can change it before it reaches you. If you redirect to it without a check, your callback
becomes an
[open redirect](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html).
For example, redirect to it only if it is a path on your own site. In the callback route above,
change the redirect:

```javascript
res.redirect(localPathOr(req.body.RelayState, "/"));

// Returns `value` if it is a path on this site; otherwise `fallback`.
function localPathOr(value, fallback) {
  if (typeof value !== "string") return fallback;
  const base = "https://sp.invalid"; // placeholder origin, used only to parse `value`
  try {
    const url = new URL(value, base);
    // A browser reads a path that starts with "//" as the address of another site
    if (url.origin === base && !url.pathname.startsWith("//")) {
      return url.pathname + url.search + url.hash;
    }
  } catch {
    // not a valid URL
  }
  return fallback;
}
```

The [SAML 2.0 bindings specification][saml-bindings] (sections 3.4.3 and 3.5.3) limits `RelayState`
to 80 bytes, so an IdP can reject a longer value. It also recommends that you protect the value from
changes. For longer paths, or for that protection, send a short random key as the `RelayState`.
Store the path on the server under that key.

The IdP can return your `RelayState` only if it received your request. Set `entryPoint` to the
`SingleSignOnService` location in the metadata of the IdP. If `entryPoint` is a link that starts a
login at the IdP, the IdP ignores your request and its `RelayState`. In a login that the IdP starts,
`req.body.RelayState` contains the value that the IdP is configured to send, if there is one.

### Single logout (SLO)

Set `logoutUrl` to the logout URL of the IdP. The default is `entryPoint`. Many IdPs accept only
signed logout messages. To sign yours, set `privateKey`, `signatureAlgorithm`, and
`digestAlgorithm`. See [Security and signatures][signatures].

The IdP sends its logout messages to your site with the Redirect binding, the POST binding, or both.
Add a route for each binding that your IdP uses. Register the URL with the IdP, and set
`logoutCallbackUrl` to it:

```javascript
// Redirect binding
app.get("/logout/callback", passport.authenticate("saml"), (req, res) => {
  res.redirect("/");
});

// POST binding
app.post(
  "/logout/callback",
  express.urlencoded({ extended: false }),
  passport.authenticate("saml"),
  (req, res) => {
    res.redirect("/");
  },
);
```

#### Your application starts the logout

`samlStrategy.logout()` gives you the URL to send the browser to. It does not end the session in
your application, so do that too:

```javascript
app.post("/logout", (req, res, next) => {
  // Get the URL first, because it needs `req.user`
  samlStrategy.logout(req, (err, url) => {
    if (err) return next(err);
    req.logout((err) => {
      if (err) return next(err);
      res.redirect(url);
    });
  });
});
```

The IdP must know which user to log out. So `req.user` must contain the `nameID` and `nameIDFormat`
from the login profile. It also needs `sessionIndex`, `nameQualifier`, and `spNameQualifier`, if the
profile has them.

When the IdP answers with a valid `LogoutResponse`, the callback route above calls its last
function.

`passport.authenticate("saml", { samlFallback: "logout-request" })` also sends the browser to the
IdP, but does not end the session in your application.

#### The IdP starts the logout

The callback route validates the `LogoutRequest` and calls your logout verify function. Then it does
these steps:

1. It compares the user that you return with `req.user`, using `assert.deepStrictEqual`.
2. It calls `req.logout()` to end the current session, even if the users do not match.
3. It answers the IdP. The logout succeeded only if a user is logged in and the users match.

If the logout verify function or `req.logout()` reports an error, Passport-SAML reports it to your
application, and does not answer the IdP.

> **Note:** Passport-SAML can end only the session of the request that brings the `LogoutRequest`.
> Some IdPs send it from a hidden frame or a form on their own site. The browser may then not send
> your session cookie, because of its `SameSite` attribute or because the browser blocks third-party
> cookies. The session then stays active. If you must end every session of a user, your application
> must find those sessions itself. Issues
> [#221](https://github.com/node-saml/passport-saml/issues/221) and
> [#419](https://github.com/node-saml/passport-saml/issues/419) describe such cases.

#### `RelayState` in a logout

- **When you start the logout,** Passport-SAML reads `RelayState` from the query string or the form
  body of that request. The IdP returns it to the callback route, in `req.query.RelayState` or
  `req.body.RelayState`. Treat it as untrusted input there too.
- **When the IdP starts the logout,** Passport-SAML returns the `RelayState` of the IdP with its
  answer, as the specification requires. Do not set `RelayState` in `additionalParams` or
  `additionalLogoutParams`, because that replaces the value of the IdP.

#### Unsigned logout messages

Set `allowUnsignedRedirectLogout` to `false` if your IdP signs its logout messages. Nothing in an
unsigned message is authenticated, so anyone can send one.

If your IdP does not sign its logout messages, ask its administrator to turn on signing. Until then,
set the option to `true`. If the option is not set, Passport-SAML also accepts an unsigned message.
Node-SAML logs a warning when it accepts one. Version 6 will reject unsigned messages.

This option is only for the Redirect binding. The POST binding always requires a signature.

### Service provider metadata

`generateServiceProviderMetadata(decryptionCert, signingCert)` generates the metadata of your site
as XML. Give it to the IdP when you register your site. You can add a route for it:

```javascript
app.get("/metadata", (req, res) => {
  res.type("application/xml").send(samlStrategy.generateServiceProviderMetadata(null, null));
});
```

- `decryptionCert`: the public certificate for `decryptionPvk`. If you do not set `decryptionPvk`,
  pass `null`.
- `signingCert`: the public certificate for `privateKey`. If you do not set `privateKey`, pass
  `null`.

`MultiSamlStrategy` also needs the request and a callback:
`generateServiceProviderMetadata(req, decryptionCert, signingCert, callback)`. It passes `req` to
`getSamlOptions` to get the correct options. Then it calls `callback(err, metadata)`.

For details, see [Service provider metadata][metadata] in the Node-SAML documentation.

## Multiple identity providers

To choose the SAML options for each request, use `MultiSamlStrategy`. Pass it a `getSamlOptions`
function:

```javascript
import passport from "passport";
import { InMemoryCacheProvider, MultiSamlStrategy } from "@node-saml/passport-saml";

const cacheProviders = new Map();

passport.use(
  new MultiSamlStrategy(
    {
      // Options that all providers share
      allowUnsignedRedirectLogout: false,
      validateInResponseTo: "always",
      rejectReplayedAssertions: true,
      getSamlOptions: async (req, done) => {
        try {
          const provider = await findProvider(req);
          if (!cacheProviders.has(provider.id)) {
            cacheProviders.set(provider.id, new InMemoryCacheProvider());
          }
          // Only copy `samlOptions` if it is a plain object. See "Copy options with care" below.
          done(null, { ...provider.samlOptions, cacheProvider: cacheProviders.get(provider.id) });
        } catch (err) {
          done(err);
        }
      },
    },
    verifyLogin, // the same verify functions as in "Create a strategy"
    verifyLogout,
  ),
);
```

`getSamlOptions` runs for every login, logout, and metadata request. Replace `findProvider()` with
your own function that finds the provider. It must find the same provider for a response as for the
request.

Call `done(null, options)` with the options of that provider, or call `done(err)`.
`MultiSamlStrategy` merges them with the options that you pass to its constructor. If both set an
option, it uses the one from `getSamlOptions`.

After the merge, `callbackUrl`, `issuer`, and `idpCert` must be set. Also set the four security
options from [Create a strategy](#create-a-strategy). Each provider needs its own `idpIssuer`.

### Copy options with care

The options that you pass to `done()` or to the constructor can inherit from a class or another
object. An inherited option that is `undefined` counts as not set. Be careful when you copy such an
object, because a security check can then be off without an error:

```javascript
class Provider {
  get idpIssuer() {
    return "https://idp.example.com";
  }
}

// This is OK: the instance itself
done(null, new Provider());

// This is OK: a copy of a plain object
const sharedOptions = { idpIssuer: "https://idp.example.com" };
done(null, { ...sharedOptions, audience: "https://sp.example.com" });

// This is OK: an object that inherits its options from another object
const tenantOptions = Object.create(sharedOptions);
done(null, tenantOptions);

// Do not do this: these copies lose every inherited option
done(null, { ...new Provider() });
done(null, { ...tenantOptions });
```

### Give each provider its own cache

`MultiSamlStrategy` creates a new Node-SAML instance for each request. Always return the same
`cacheProvider` for one provider, as in the example. A response can then find the ID of its request.
If there is no `cacheProvider`, the result depends on the option:

- **`validateInResponseTo: "always"`:** `MultiSamlStrategy` reports an error when a login starts.
- **`validateInResponseTo: "ifPresent"`:** Node-SAML rejects every response with an `InResponseTo`
  on its `Response` element.
- **`rejectReplayedAssertions: true`:** `MultiSamlStrategy` reports an error when a login starts, or
  when it receives a `SAMLResponse` in a POST.

Do not share one `cacheProvider` between providers. A response to a request for one provider then
passes the `InResponseTo` check at the callback of another provider. This also happens if you set
the `cacheProvider` only in the constructor.

An `InMemoryCacheProvider` works in one process. If more than one process handles your logins and
logouts, write a `cacheProvider` for a store that they all share. That can be Redis or your
database. Keep the entries of each provider separate, for example with a key prefix. The [Node-SAML
documentation][cache-provider] describes the methods that it needs, and when to delete entries.

## Config parameter details

These options are related directly to Passport-SAML. Node-SAML describes [all other
options][node-saml-config].

Pass these to the constructor:

- `name`: the name of the strategy. The default is `saml`. Set it if you create more than one
  strategy, for example so that users of one site can log in with different IdPs. Use different URLs
  for each IdP, and pass the name to `passport.authenticate()`.
- `passReqToCallback`: if this is `true`, the verify functions receive `req` as their first
  argument. The default is `false`.
- `additionalParams`: an object with parameters to add to every message that Passport-SAML sends to
  the IdP. In a redirect, they are query parameters. With `authnRequestBinding: "HTTP-POST"`, they
  are hidden fields in the login form.

Pass these to `passport.authenticate()`:

- `additionalParams`: parameters for this message only. They replace any configured parameters with
  the same name, from `additionalParams`, `additionalAuthorizeParams`, or `additionalLogoutParams`.
- `samlFallback`: what to do if the request contains no `SAMLRequest` and no `SAMLResponse`.
  `"login-request"` starts a login, and is the default. `"logout-request"` starts a logout.

```javascript
app.get(
  "/login",
  passport.authenticate("saml", { additionalParams: { username: "user@example.com" } }),
);
```

## Usage with Active Directory Federation Services

In ADFS, create a relying party trust for your site. Use the value of `issuer` as its identifier.
This is a configuration for ADFS:

```javascript
const adfsOptions = {
  entryPoint: "https://adfs.example.com/adfs/ls/",
  issuer: "https://sp.example.com/login/callback",
  callbackUrl: "https://sp.example.com/login/callback",
  idpCert: "MIICizCCAfQCCQCY8tKaMc0BMjANBgkqh ... W==",
  idpIssuer: "http://adfs.example.com/adfs/services/trust",
  authnContext: ["http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/windows"],
  identifierFormat: null,
};
```

Also set the other security options from [Create a strategy](#create-a-strategy).

By default, ADFS signs only the assertion in its response. Passport-SAML rejects a response if its
outer `Response` element is not signed. Configure ADFS to sign both:

```powershell
Set-AdfsRelyingPartyTrust -TargetName "<relying party name>" -SamlResponseSignature MessageAndAssertion
```

If you cannot change the relying party trust, set `wantAuthnResponseSigned: false` instead.
Passport-SAML still requires the signature of the assertion.

For more detailed instructions, see the
[ADFS documentation](https://github.com/node-saml/passport-saml/wiki/How-to-use-with-ADFS).

## Node support policy

We support only [Long-Term Support](https://github.com/nodejs/Release) (LTS) versions of Node. Our
time is limited, and support for LTS versions helps the most users.

This package may also work on newer versions of Node. It is less likely to work on older versions,
because we use the features of the oldest LTS version that we support.

The `engines` field in [`package.json`](package.json) is the definitive statement of what we
support. When an LTS version of Node reaches its end of life, we remove it from that field. This is
a breaking change, so we publish a new major version of this package.

We do not add support for an end-of-life version of Node to the current major version. We close any
issue or pull request that asks for this. We accept code that makes this package run on newer
versions of Node that are not LTS.

Older major versions of this package support older versions of Node. We do not work on them
ourselves, but we may accept a pull request that fixes a problem in one of them.

## Contributing

Issues and pull requests are welcome. [`AGENTS.md`](AGENTS.md) describes the standards of this
repository. To report a vulnerability, see [`SECURITY.md`](SECURITY.md).

## Project history

@bergie started the project in 2012, based on the
[express-saml](https://github.com/bozzltron/express-saml) library by Michael Bosworth. @ploer was
the primary maintainer from 2014 to 2016, and @markstos from 2017 to 2020. In 2020, @markstos
created the node-saml organization to build a team of maintainers. Since then, @cjbarth has been the
primary maintainer, with major contributions from @gugu and @zoellner.

The team rewrote the project in TypeScript. It also moved the SAML code to Node-SAML, which you can
use without Passport. Almost 100 other developers have contributed improvements. Volunteers maintain
the project.

## Changelog

The [Releases](https://github.com/node-saml/passport-saml/releases) page and the
[CHANGELOG](./CHANGELOG.md) list the changes in each release.

## Past sponsors

![stytchauth](https://github.com/stytchauth.png?size=30) [stytchauth](https://github.com/stytchauth)

## Copyright notices

“[OASIS](http://www.oasis-open.org/)”, “SAML”, and “Security Assertion Markup Language” are
trademarks of OASIS, the open standards consortium where the SAML specification is owned and
developed. SAML is a copyrighted © work of OASIS Open. All rights reserved.

[node-saml]: https://github.com/node-saml/node-saml/blob/master/README.md
[profile]: https://github.com/node-saml/node-saml/blob/master/README.md#the-profile
[node-saml-config]:
  https://github.com/node-saml/node-saml/blob/master/README.md#config-parameter-details
[in-response-to]: https://github.com/node-saml/node-saml/blob/master/README.md#inresponseto
[cache-provider]: https://github.com/node-saml/node-saml/blob/master/README.md#cache-provider
[signatures]: https://github.com/node-saml/node-saml/blob/master/README.md#security-and-signatures
[metadata]: https://github.com/node-saml/node-saml/blob/master/README.md#service-provider-metadata
[troubleshooting]: https://github.com/node-saml/node-saml/blob/master/README.md#troubleshooting
[saml-bindings]: https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
