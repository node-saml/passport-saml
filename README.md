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

Passport-SAML is a [SAML 2.0](https://en.wikipedia.org/wiki/SAML_2.0) authentication provider for
[Passport](https://www.passportjs.org/), the authentication library for Node.js.

Passport-SAML has been tested with these identity providers: OneLogin, Okta, Shibboleth, providers
based on [SimpleSAMLphp](https://simplesamlphp.org/), and
[Active Directory Federation Services](https://en.wikipedia.org/wiki/Active_Directory_Federation_Services)
(ADFS).

## Sponsors

![workos](https://github.com/workos.png?size=30) [workos](https://github.com/workos)

## Installation

```shell
npm install @node-saml/passport-saml
```

## Usage

Passport-SAML is the service provider (SP) side of a SAML login. It sends users to your identity
provider (IdP) to log in. Then it validates the response that the IdP sends back.

First, register your site with the IdP. Most IdPs accept the
[metadata](#generateserviceprovidermetadata-decryptioncert-signingcert-) that Passport-SAML
generates. You need these values from the IdP:

- its single sign-on URL, for `entryPoint`
- its signing certificate, for `idpCert`
- its entity ID, for `idpIssuer`

The examples use ES modules. Save them as `.mjs` files, or set `"type": "module"` in `package.json`.
With CommonJS, use `require()` with the same names. In the examples, `https://sp.example.com` is
your site, and `https://idp.example.com` is the IdP.

### Configure strategy

Passport-SAML passes most options of the `Strategy` constructor to the Node-SAML library. The
[Node-SAML documentation](https://github.com/node-saml/node-saml/blob/master/README.md) describes
those options, and how SAML logins and logouts work.

#### Config parameter details

These options are related directly to Passport-SAML. For all other options, see the
[Node-SAML documentation](https://github.com/node-saml/node-saml/blob/master/README.md).

- `additionalParams`: an object with parameters to add to every message that Passport-SAML sends to
  the IdP. In a redirect, they are query parameters. With `authnRequestBinding: "HTTP-POST"`, they
  are hidden fields in the login form. You can also pass `additionalParams` to
  `passport.authenticate()`. Those replace any configured parameters with the same name, from
  `additionalParams`, `additionalAuthorizeParams`, or `additionalLogoutParams`.
- `passReqToCallback`: if this is `true`, the sign-on and logout functions receive `req` as their
  first argument. The default is `false`.
- `name`: the name of the strategy. The default is `saml`. Set it if you create more than one
  strategy, for example so that users of one site can log in with different IdPs. Use different URLs
  for each IdP, and pass the name to `passport.authenticate()`.

#### Examples

The IdP sends its response to `callbackUrl`.
[Provide the authentication callback](#provide-the-authentication-callback) shows how to add the
route for it.

```javascript
import { readFileSync } from "node:fs";
import passport from "passport";
import { Strategy as SamlStrategy } from "@node-saml/passport-saml";

const samlStrategy = new SamlStrategy(
  {
    callbackUrl: "https://sp.example.com/login/callback",
    entryPoint: "https://idp.example.com/sso",
    issuer: "https://sp.example.com/metadata",
    idpCert: readFileSync("./idp-signing-cert.pem", "utf-8"),
    idpIssuer: "https://idp.example.com/metadata", // the entity ID of the IdP
    allowUnsignedRedirectLogout: false,
    validateInResponseTo: "always", // accept only a response to a request that this app sent
    rejectReplayedAssertions: true, // accept each assertion only once
  },
  // Sign-on: return the user the IdP authenticated
  async (profile, done) => {
    try {
      done(null, await findUserByEmail(profile.email));
    } catch (err) {
      done(err);
    }
  },
  // Logout: return the user the IdP is logging out
  async (profile, done) => {
    try {
      done(null, await findUserByNameID(profile.nameID));
    } catch (err) {
      done(err);
    }
  },
);

passport.use(samlStrategy);
```

Replace `findUserByEmail()` and `findUserByNameID()` with your own functions that find a user. When
a user logs in, `profile` contains the `nameID` and the attributes from the SAML assertion.
`profile.email` comes from an `email` or `mail` attribute, if the IdP sends one.

- **Sign-on:** call `done(null, user)` to log the user in. If there is no user (`null`, `undefined`,
  or `false`), the login fails. Call `done(err)` to report an error.
- **Logout:** this function runs when the IdP sends a `LogoutRequest`. Passport-SAML compares the
  user that you return with `req.user`, using `assert.deepStrictEqual`. It tells the IdP that the
  logout succeeded only if they match. It logs out the current session in both cases.

Set `idpIssuer` to the entity ID of your IdP. Passport-SAML then rejects a message from another
issuer. To turn off this check, set `idpIssuer` to `false`. Some IdPs sign for more than one issuer
with the same key. Without this check, Passport-SAML accepts a message from any of them. If
`idpIssuer` is not set, Node-SAML logs a warning. Its next major version requires this option.

Set `allowUnsignedRedirectLogout` to `false` if your IdP signs its logout messages. This option is
only for the Redirect binding. The POST binding always requires a signature. Nothing in an unsigned
message is authenticated, so anyone can send one. If the option is not set, Passport-SAML accepts an
unsigned message, and Node-SAML logs a warning. If your IdP does not sign its logout messages, ask
its administrator to turn on signing. Until then, set the option to `true`. Version 6 will reject
unsigned messages.

Set `validateInResponseTo` and `rejectReplayedAssertions`. If one of them is not set, Node-SAML logs
a warning. Its next major version requires `validateInResponseTo`, and rejects a replayed assertion
by default.

- `validateInResponseTo: "always"` also rejects a login that the IdP starts. The
  [InResponseTo](https://github.com/node-saml/node-saml/blob/master/README.md#inresponseto) section
  of the Node-SAML documentation describes the other values.
- Both options keep IDs in a `cacheProvider`. By default, it uses the memory of the process. If more
  than one process handles your logins and logouts, set a
  [shared one](https://github.com/node-saml/node-saml/blob/master/README.md#cache-provider).

### Configure strategy for multiple providers

To choose the SAML configuration for each request, use `MultiSamlStrategy`. Pass it a
`getSamlOptions` function:

```javascript
import passport from "passport";
import { MultiSamlStrategy } from "@node-saml/passport-saml";

passport.use(
  new MultiSamlStrategy(
    {
      passReqToCallback: true, // pass `req` to the sign-on and logout functions below
      getSamlOptions: async (req, done) => {
        try {
          const provider = await findProvider(req);
          done(null, provider.samlOptions);
        } catch (err) {
          done(err);
        }
      },
    },
    // Sign-on
    async (req, profile, done) => {
      try {
        done(null, await findUserByEmail(profile.email));
      } catch (err) {
        done(err);
      }
    },
    // Logout
    async (req, profile, done) => {
      try {
        done(null, await findUserByNameID(profile.nameID));
      } catch (err) {
        done(err);
      }
    },
  ),
);
```

`getSamlOptions` runs on every request that reaches the strategy. Replace `findProvider()` with your
own function that finds the provider. Call `done(null, options)` with the options of that provider,
or call `done(err)`.

`MultiSamlStrategy` merges these options with the options that you pass to its constructor. If both
set an option, it uses the one from `getSamlOptions`. So you can put the options that all providers
share in the constructor.

After the merge, `callbackUrl`, `issuer`, and `idpCert` must be set. As for `Strategy`, also set
`idpIssuer`, `allowUnsignedRedirectLogout`, `validateInResponseTo`, and `rejectReplayedAssertions`
for each provider. If you turn on one of the last two, you also need a `cacheProvider`, as described
below.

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

For each request, `MultiSamlStrategy` creates a new Node-SAML `SAML` instance from the merged
options. If those options have no `cacheProvider`, each instance starts with its own empty cache in
memory. The callback then cannot find the request ID that Node-SAML saved when the login started.
The result depends on the option:

- **`validateInResponseTo: "always"`:** no login could succeed. So `MultiSamlStrategy` reports an
  error when a login starts, and does not send the user to the IdP.
- **`validateInResponseTo: "ifPresent"`:** Node-SAML rejects every response with an `InResponseTo`
  on its `Response` element.
- **`rejectReplayedAssertions: true`:** Node-SAML could not recognize an assertion that arrives a
  second time. So `MultiSamlStrategy` reports an error when a login starts, or when it receives a
  `SAMLResponse` in a POST.

Return a `cacheProvider` from `getSamlOptions`. For one provider, always return the same
`cacheProvider`. A response can then find the cache that contains the ID of its request. If your
application runs in one process, you can use an `InMemoryCacheProvider` from `@node-saml/node-saml`.
Create one for each provider, and only once:

```javascript
import { InMemoryCacheProvider } from "@node-saml/node-saml";

const cacheProviders = new Map();

async function getSamlOptions(req, done) {
  try {
    const provider = await findProvider(req);
    if (!cacheProviders.has(provider.id)) {
      cacheProviders.set(provider.id, new InMemoryCacheProvider());
    }
    // Only copy `samlOptions` if it is a plain object. A copy of a class instance loses its getters.
    done(null, { ...provider.samlOptions, cacheProvider: cacheProviders.get(provider.id) });
  } catch (err) {
    done(err);
  }
}
```

You can also pass one `cacheProvider` to the `MultiSamlStrategy` constructor, but then all providers
share it. A response to a request for one provider then passes the `InResponseTo` check at the
callback of another provider.

If more than one process handles your logins and logouts, the `cacheProvider` needs a store that
they all share, such as Redis or your database. Keep the entries of each provider separate in that
store, for example with a key prefix.

A `cacheProvider` is an object with the methods `saveAsync(key, value)`, `getAsync(key)`, and
`removeAsync(key)`. The TypeScript type `CacheProvider` and the
[Node-SAML documentation](https://github.com/node-saml/node-saml/blob/master/README.md#cache-provider)
describe it. Two more methods are optional. Each of them must be one atomic operation in your store:

- `consumeAsync(key)` removes a key and returns its value. If two copies of a response arrive at the
  same moment, only one is accepted.
- `saveIfAbsentAsync(key, value, expiresAtMs)` saves a key only if it is absent. It resolves to
  `true` if it saved the key, and to `false` if not. `rejectReplayedAssertions` requires this
  method.

Node-SAML removes a request ID only when a response to that request arrives. Configure the store to
delete request IDs after `requestIdExpirationPeriodMs`, which is 8 hours by default. If you do not,
the store keeps the IDs of logins that users did not complete.

### Provide the authentication callback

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

### Authenticate requests

On the route that starts a login, call `passport.authenticate()` with the strategy name `saml`. It
sends the browser to the `entryPoint` of the IdP:

```javascript
app.get("/login", passport.authenticate("saml"));
```

To add parameters to the request, or to replace configured ones, pass `additionalParams`:

```javascript
app.get(
  "/login",
  passport.authenticate("saml", { additionalParams: { username: "user@example.com" } }),
);
```

With `authnRequestBinding: "HTTP-POST"`, these parameters are hidden fields in the form that the
browser posts to the IdP.

You can also pass `samlFallback` to `passport.authenticate()`. It tells Passport-SAML what to do if
`req.query` and `req.body` contain no `SAMLRequest` and no `SAMLResponse`:

- `"login-request"` starts a login. This is the default.
- `"logout-request"` starts a logout.

### Return users to where they started with `RelayState`

`RelayState` is a short value that you send to the IdP with a SAML request. The IdP returns it,
unchanged, with its response. Use it to return users to the page that they asked for before they had
to log in.

To send a `RelayState`, put it in the query string or the form body of the request that starts the
login. Passport-SAML sends it to the IdP with the `AuthnRequest`. With the HTTP-Redirect binding, it
is a query parameter. With HTTP-POST, it is a hidden form field. You do not have to change the
`/login` route above:

```javascript
// When a page needs a logged-in user, send them to log in and remember where they were going
res.redirect(`/login?RelayState=${encodeURIComponent(req.originalUrl)}`);
```

The IdP posts the value to your callback URL with the `SAMLResponse`. You can read it from
`req.body.RelayState`. Passport-SAML does not use it or change it.

The signature of a SAML response does not cover `RelayState`. The IdP posts it as a separate form
field, so anyone can change it before it reaches you. Treat it as untrusted input. If you redirect
to it without a check, your callback becomes an
[open redirect](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html).
For example, redirect to it only if it is a path on your own site:

```javascript
app.post(
  "/login/callback",
  express.urlencoded({ extended: false }),
  passport.authenticate("saml", { failureRedirect: "/" }),
  (req, res) => {
    res.redirect(localPathOr(req.body.RelayState, "/"));
  },
);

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

The SAML 2.0 bindings specification
([sections 3.4.3 and 3.5.3](https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf))
limits `RelayState` to 80 bytes, so an IdP can reject a longer value. The specification also
recommends that you protect the value from changes "by using a checksum, a pseudo-random value, or
similar means".

If your paths can be longer than 80 bytes, or if you want that protection, send a short random key
as the `RelayState`. Store the path on the server under that key.

Logout works in the same way:

- **When you start the logout,** with `strategy.logout(req, callback)` or
  `samlFallback: "logout-request"`, Passport-SAML reads `RelayState` from that request. It sends the
  value with the `LogoutRequest`. The IdP returns it with its `LogoutResponse`. It is then in
  `req.query.RelayState` or `req.body.RelayState`, depending on the binding.
- **When the IdP starts the logout,** Passport-SAML returns the `RelayState` of the IdP with its
  `LogoutResponse`, as the specification requires.

The IdP can return your `RelayState` only if it received your request. Set `entryPoint` to the
single sign-on service URL of the IdP, which is the `SingleSignOnService` location in its metadata.
If `entryPoint` is a link that starts an IdP-initiated login, the IdP ignores the `AuthnRequest` and
its `RelayState`. In an IdP-initiated login, `req.body.RelayState` contains the value that the IdP
is configured to send, if there is one.

### generateServiceProviderMetadata( decryptionCert, signingCert )

This method generates the metadata of your SP. You can give it to the IdP when you register your
site. Add a route for it:

```javascript
app.get("/metadata", (req, res) => {
  res.type("application/xml").send(samlStrategy.generateServiceProviderMetadata(null));
});
```

- `decryptionCert`: pass it if you configure `decryptionPvk`. If not, pass `null`.
- `signingCert`: pass it if you configure `privateKey`. If not, pass `null`. With `Strategy`, you
  can also leave it out.

For details, see
[Service provider metadata](https://github.com/node-saml/node-saml#service-provider-metadata) in the
Node-SAML documentation.

`MultiSamlStrategy` also has this method, but it needs a request and a callback:
`generateServiceProviderMetadata(req, decryptionCert, signingCert, callback)`. It passes `req` to
`getSamlOptions` to get the correct options. Then it calls `callback(err, metadata)`.

## Usage with Active Directory Federation Services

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

In ADFS, create a relying party trust for your service. Use the value of `issuer` as its identifier.

By default, ADFS signs only the assertion in its response. Passport-SAML rejects a response if its
outer `Response` element is not signed. Configure ADFS to sign both:

```powershell
Set-AdfsRelyingPartyTrust -TargetName "<relying party name>" -SamlResponseSignature MessageAndAssertion
```

If you cannot change the relying party trust, set `wantAuthnResponseSigned: false` instead.
Passport-SAML still requires the signature of the assertion.

For more detailed instructions, see the
[ADFS documentation](https://github.com/node-saml/passport-saml/wiki/How-to-use-with-ADFS).

## SLO (single logout)

Passport-SAML supports SLO through Node-SAML.

Note: Passport-SAML does not support every case of IdP-initiated SLO. Your logout function decides
whether the IdP receives the answer "Success". Passport-SAML has no hooks or interfaces for
IdP-initiated SLO that works in all conditions, so you must add what your application needs. This
depends on your use cases, your implementation, and your deployment, such as the location of the IdP
in relation to the SP. Issues [#221](https://github.com/node-saml/passport-saml/issues/221) and
[#419](https://github.com/node-saml/passport-saml/issues/419) describe some of the cases to
consider.

## ChangeLog

The [Releases](https://github.com/node-saml/passport-saml/releases) page and the
[CHANGELOG](./CHANGELOG.md) list the changes in each release.

## FAQ

### Is there an example I can look at?

Gerard Braad provides an example application at <https://github.com/gbraad/passport-saml-example/>.
It was written for passport-saml 1.x, and some option names are different now. For example, `cert`
is now `idpCert`. Use this README for the current options.

## Node Support Policy

We support only [Long-Term Support](https://github.com/nodejs/Release) (LTS) versions of Node. Our
time is limited, and support for LTS versions helps the most users.

This package may also work on newer versions of Node. It is less likely to work on older versions,
because we use the features of the oldest LTS version that we support.

When an LTS version of Node reaches its end of life, we remove it from the `engines` field in our
`package.json`. This is a breaking change, so we publish a new major version of this package.

We do not accept requests to support an end-of-life version of Node. We close any issue or pull
request that asks for this. We accept code that makes this package run on newer versions of Node
that are not LTS.

## Project History

@bergie started the project in 2012, based on the
[express-saml](https://github.com/bozzltron/express-saml) library by Michael Bosworth. @ploer was
the primary maintainer from 2014 to 2016, and @markstos from 2017 to 2020. In 2020, @markstos
created the node-saml organization to build a team of maintainers. Major contributors and the
authors of forks were invited, so that all the improvements could be maintained in one place.

Since 2020, @cjbarth has been the primary maintainer, with major contributions from @gugu and
@zoellner. The team rewrote the project in TypeScript. It also moved the SAML code to a separate
`node-saml` module, which you can use without Passport. Almost 100 other developers have contributed
improvements.

Volunteers maintain the project. Small and large contributions are welcome.

## Past sponsors

![stytchauth](https://github.com/stytchauth.png?size=30) [stytchauth](https://github.com/stytchauth)

## Copyright Notices

“[OASIS](http://www.oasis-open.org/)”, “SAML”, and “Security Assertion Markup Language” are
trademarks of OASIS, the open standards consortium where the SAML specification is owned and
developed. SAML is a copyrighted © work of OASIS Open. All rights reserved.
