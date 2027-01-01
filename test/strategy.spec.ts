"use strict";

import { sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { deflateRawSync, inflateRawSync } from "node:zlib";
import { InMemoryCacheProvider, Profile, ValidateInResponseTo } from "@node-saml/node-saml";
import { expect } from "chai";
import type { Request } from "express";
import { AbstractStrategy, MultiSamlStrategy, Strategy as SamlStrategy } from "../src";
import {
  AuthenticateOptions,
  MultiStrategyConfig,
  MultiStrategyConstructorConfig,
  PassportSamlConstructorConfig,
  RequestWithUser,
  StrategyOptionsCallback,
  VerifiedCallback,
  VerifyWithoutRequest,
} from "../src/types";

const noop = () => undefined;

const IDP_KEY = readFileSync("./test/static/acme_tools_com.key", "utf-8");
const IDP_CERT = readFileSync("./test/static/acme_tools_com.cert", "utf-8");
// Verifies the signed messages in `test/static/` that the POST-binding tests use.
const POST_CERT = readFileSync("./test/static/cert.pem", "utf-8");

const CONFIG_WITHOUT_IDP_ISSUER: PassportSamlConstructorConfig = {
  callbackUrl: "https://sp.example.com/callback",
  issuer: "https://sp.example.com",
  entryPoint: "https://idp.example.com/sso",
  logoutUrl: "https://idp.example.com/slo",
  idpCert: IDP_CERT,
  validateInResponseTo: ValidateInResponseTo.never,
  rejectReplayedAssertions: false,
};
const CONFIG = { ...CONFIG_WITHOUT_IDP_ISSUER, idpIssuer: "https://idp.example.com" };

// These return different users, so that a test fails if the strategy calls the wrong one.
function signonVerify(profile: Profile | null, done: VerifiedCallback) {
  done(null, { loggedInAs: profile?.nameID.trim() });
}
function logoutVerify(profile: Profile | null, done: VerifiedCallback) {
  done(null, { name: profile?.nameID });
}

function failToFindUser(_profile: Profile | null, done: VerifiedCallback) {
  done(new Error("The user database is down"));
}

function createStrategy(
  options: Partial<PassportSamlConstructorConfig> = {},
  verify: { signon?: VerifyWithoutRequest; logout?: VerifyWithoutRequest } = {},
) {
  return new SamlStrategy(
    { ...CONFIG, ...options },
    verify.signon ?? signonVerify,
    verify.logout ?? logoutVerify,
  );
}

function createMultiSamlStrategy(options?: Partial<PassportSamlConstructorConfig>) {
  return new MultiSamlStrategy(
    { ...CONFIG, getSamlOptions: (_req, done) => done(null, options) },
    signonVerify,
    logoutVerify,
  );
}

interface Answer {
  redirectedTo?: URL;
  sentForm?: string;
  user?: unknown;
  info?: unknown;
  passedOn?: boolean;
  failedWith?: number;
  sessionEnded: boolean;
}

/** Resolves to what the strategy did with the request, and rejects with the error it reported. */
function authenticate(
  strategy: AbstractStrategy,
  request: object,
  options: AuthenticateOptions = {},
) {
  return new Promise<Answer>((resolve, reject) => {
    let sessionEnded = false;
    strategy.redirect = (url) => resolve({ redirectedTo: new URL(url), sessionEnded });
    strategy.success = (user, info) => resolve({ user, info, sessionEnded });
    strategy.pass = () => resolve({ passedOn: true, sessionEnded });
    strategy.fail = (info: unknown, status?: number) =>
      resolve({ failedWith: status, info, sessionEnded });
    strategy.error = reject;
    const received = {
      user: { name: "some user" },
      logout: (done: () => void) => {
        sessionEnded = true;
        done();
      },
      res: { send: (sentForm: string) => resolve({ sentForm, sessionEnded }) },
      ...request,
    };
    try {
      strategy.authenticate(received as unknown as Request, options);
    } catch {
      reject(new Error("authenticate() threw instead of calling error()"));
    }
  });
}

async function errorFrom(answer: Promise<unknown>) {
  return answer.then(
    () => "no error",
    (err: Error) => err.message,
  );
}

/** Resolves to what the callback received, and rejects with the error it received. */
function callbackResult<T>(start: (callback: (err: Error | null, result?: T) => void) => void) {
  return new Promise<T | undefined>((resolve, reject) => {
    try {
      start((err, result) => (err ? reject(err) : resolve(result)));
    } catch {
      reject(new Error("threw instead of calling the callback"));
    }
  });
}

function startLogout(strategy: SamlStrategy | MultiSamlStrategy) {
  const request = { user: { nameID: "some user", nameIDFormat: "persistent" } };
  return callbackResult<string | null>((callback) =>
    strategy.logout(request as unknown as RequestWithUser, callback),
  );
}

function generateMetadata(strategy: MultiSamlStrategy) {
  return callbackResult<string>((callback) =>
    strategy.generateServiceProviderMetadata({} as Request, null, null, callback),
  );
}

function logoutStatus(url?: URL) {
  const response = Buffer.from(url?.searchParams.get("SAMLResponse") ?? "", "base64");
  return /StatusCode Value="([^"]*)"/.exec(inflateRawSync(response).toString())?.[1];
}

function encodeMessage(xml: string) {
  return encodeURIComponent(deflateRawSync(xml).toString("base64"));
}

const ENVELOPE = `xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" Version="2.0" IssueInstant="${new Date().toISOString()}"`;
function logoutRequestFrom(issuer: string) {
  const xml = `<samlp:LogoutRequest ${ENVELOPE} ID="_request"><saml:Issuer>${issuer}</saml:Issuer><saml:NameID>some user</saml:NameID></samlp:LogoutRequest>`;
  return `SAMLRequest=${encodeMessage(xml)}`;
}
const LOGOUT_REQUEST = logoutRequestFrom("https://idp.example.com");
const LOGOUT_RESPONSE = `SAMLResponse=${encodeMessage(
  `<samlp:LogoutResponse ${ENVELOPE} ID="_response" InResponseTo="_logout"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>`,
)}`;

function signed(query: string) {
  const sigAlg = encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");
  const octets = `${query}&SigAlg=${sigAlg}`;
  const signature = sign("sha256", Buffer.from(octets), IDP_KEY).toString("base64");
  return `${octets}&Signature=${encodeURIComponent(signature)}`;
}

function redirectRequest(queryString: string) {
  const query: Record<string, string | string[]> = Object.fromEntries(
    new URLSearchParams(queryString),
  );
  return { url: `/callback?${queryString}`, query };
}

/** A request as Express 4 parses it, which reads a parameter `[name]` as another `name`. */
function redirectRequestWithBrackets(queryString: string, name: string, value: string) {
  const request = redirectRequest(queryString);
  request.url += `&[${name}]=${value}`;
  request.query[name] = name in request.query ? [request.query[name] as string, value] : value;
  return request;
}

function postRequest(parameter: "SAMLRequest" | "SAMLResponse", file: string) {
  const message = readFileSync(`./test/static/${file}`).toString("base64");
  return {
    url: "/callback",
    query: {},
    body: { [parameter]: message, RelayState: "idp-state" },
  };
}

describe("Strategy()", function () {
  it("should require ctor `options` argument", function () {
    // @ts-expect-error `noop` is not a valid options object
    expect(() => new SamlStrategy(noop)).to.throw("Mandatory SAML options missing");
  });

  it("should require that `signonVerify` be a function", function () {
    // @ts-expect-error `{}` is not a valid options object
    expect(() => new SamlStrategy({}, {})).to.throw(
      "SAML authentication strategy requires a verify function",
    );
  });

  describe("starting a login", function () {
    it("redirects to entryPoint, with the RelayState from the query string", async function () {
      const request = { query: { RelayState: "/reports/42" } };

      const { redirectedTo } = await authenticate(createStrategy(), request);

      expect(redirectedTo?.href).to.match(/^https:\/\/idp\.example\.com\/sso\?/);
      expect(redirectedTo?.searchParams.has("SAMLRequest")).to.equal(true);
      expect(redirectedTo?.searchParams.get("RelayState")).to.equal("/reports/42");
    });

    it("adds the additionalParams given to authenticate() to the URL", async function () {
      const request = { headers: { host: "sp.example.com" } };

      const { redirectedTo } = await authenticate(createStrategy(), request, {
        additionalParams: { username: "user@example.com" },
      });

      expect(redirectedTo?.searchParams.get("username")).to.equal("user@example.com");
    });

    it("sends a form under authnRequestBinding: HTTP-POST, with the RelayState from the body", async function () {
      const strategy = createStrategy({ authnRequestBinding: "HTTP-POST" });

      const { sentForm } = await authenticate(strategy, { body: { RelayState: "/reports/42" } });

      expect(sentForm).to.contain('action="https://idp.example.com/sso"');
      expect(sentForm).to.contain('name="SAMLRequest"');
      expect(sentForm).to.contain('name="RelayState" value="/reports/42"');
    });

    it("adds the additionalParams given to authenticate() to the form under HTTP-POST", async function () {
      const strategy = createStrategy({ authnRequestBinding: "HTTP-POST" });
      const options = { additionalParams: { username: "user@example.com" } };

      const { sentForm } = await authenticate(strategy, {}, options);

      expect(sentForm).to.contain('name="username" value="user@example.com"');
    });

    it("reports an error if entryPoint is not set", async function () {
      const strategy = createStrategy({ entryPoint: undefined });

      expect(await errorFrom(authenticate(strategy, {}))).to.equal("entryPoint is required");
    });
  });

  describe("starting a logout", function () {
    const user = { nameID: "some user", nameIDFormat: "format" };

    it("redirects to logoutUrl under samlFallback: logout-request", async function () {
      const { redirectedTo } = await authenticate(
        createStrategy(),
        { user },
        { samlFallback: "logout-request" },
      );

      expect(redirectedTo?.href).to.match(/^https:\/\/idp\.example\.com\/slo\?SAMLRequest=/);
    });

    it("sends the RelayState and the additionalParams given to authenticate()", async function () {
      const { redirectedTo } = await authenticate(
        createStrategy(),
        { user, query: { RelayState: "/goodbye" } },
        { samlFallback: "logout-request", additionalParams: { locale: "fr" } },
      );

      expect(redirectedTo?.searchParams.get("RelayState")).to.equal("/goodbye");
      expect(redirectedTo?.searchParams.get("locale")).to.equal("fr");
    });

    it("reports an error if neither logoutUrl nor entryPoint is set", async function () {
      const strategy = createStrategy({ logoutUrl: undefined, entryPoint: undefined });

      expect(
        await errorFrom(authenticate(strategy, { user }, { samlFallback: "logout-request" })),
      ).to.equal("entryPoint is required");
    });

    it("gives the callback of logout() an error if neither logoutUrl nor entryPoint is set", async function () {
      const strategy = createStrategy({ logoutUrl: undefined, entryPoint: undefined });

      expect(await errorFrom(startLogout(strategy))).to.equal("entryPoint is required");
    });

    it("gives the callback of logout() a URL with the RelayState", async function () {
      const request = { user, query: { RelayState: "/goodbye" } } as unknown as RequestWithUser;

      const url = await new Promise<string>((resolve, reject) => {
        createStrategy().logout(request, (err, url) => (err ? reject(err) : resolve(url ?? "")));
      });

      expect(url).to.match(/^https:\/\/idp\.example\.com\/slo\?SAMLRequest=/);
      expect(new URL(url).searchParams.get("RelayState")).to.equal("/goodbye");
    });
  });

  describe("Redirect-binding LogoutRequest", function () {
    it("is answered with success and its RelayState, and ends the session", async function () {
      // `'` is signed as it is, but a URL parser escapes it.
      const request = redirectRequest(signed(`${LOGOUT_REQUEST}&RelayState=idp's%20state`));

      const { redirectedTo, sessionEnded } = await authenticate(createStrategy(), request);

      expect(redirectedTo?.href).to.match(/^https:\/\/idp\.example\.com\/slo\?SAMLResponse=/);
      expect(logoutStatus(redirectedTo)).to.equal("urn:oasis:names:tc:SAML:2.0:status:Success");
      expect(redirectedTo?.searchParams.get("RelayState")).to.equal("idp's state");
      expect(sessionEnded).to.equal(true);
    });

    it("is answered with a failure if it names another user, and ends the session", async function () {
      const request = { ...redirectRequest(signed(LOGOUT_REQUEST)), user: { name: "other user" } };

      const { redirectedTo, sessionEnded } = await authenticate(createStrategy(), request);

      expect(logoutStatus(redirectedTo)).to.equal("urn:oasis:names:tc:SAML:2.0:status:Requester");
      expect(sessionEnded).to.equal(true);
    });

    it("is answered with the additionalParams given to authenticate()", async function () {
      const request = redirectRequest(signed(LOGOUT_REQUEST));

      const { redirectedTo } = await authenticate(createStrategy(), request, {
        additionalParams: { locale: "fr" },
      });

      expect(redirectedTo?.searchParams.has("SAMLResponse")).to.equal(true);
      expect(redirectedTo?.searchParams.get("locale")).to.equal("fr");
    });

    it("reports an error if neither logoutUrl nor entryPoint is set", async function () {
      const strategy = createStrategy({ logoutUrl: undefined, entryPoint: undefined });

      expect(
        await errorFrom(authenticate(strategy, redirectRequest(signed(LOGOUT_REQUEST)))),
      ).to.equal("entryPoint is required");
    });

    it("is not answered if the verify function returns an error", async function () {
      const strategy = createStrategy({}, { logout: failToFindUser });

      expect(
        await errorFrom(authenticate(strategy, redirectRequest(signed(LOGOUT_REQUEST)))),
      ).to.equal("The user database is down");
    });

    it("is not answered with success if the session cannot be ended", async function () {
      const request = {
        ...redirectRequest(signed(LOGOUT_REQUEST)),
        logout: (done: (err: Error) => void) => {
          setTimeout(() => done(new Error("The session store is down")), 50);
        },
      };

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The session store is down",
      );
    });

    it("is not answered with success if a wrapper around logout() passes on an error", async function () {
      const request = {
        ...redirectRequest(signed(LOGOUT_REQUEST)),
        logout: (...args: ((err: Error) => void)[]) => {
          setTimeout(() => args[0](new Error("The session store is down")), 50);
        },
      };

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The session store is down",
      );
    });

    it("is answered if the application's logout() returns a promise and takes no callback", async function () {
      const request = { ...redirectRequest(signed(LOGOUT_REQUEST)), logout: async () => {} };

      const { redirectedTo } = await authenticate(createStrategy(), request);

      expect(redirectedTo?.searchParams.has("SAMLResponse")).to.equal(true);
    });

    it("is not answered with success if the application's logout() returns a promise that rejects", async function () {
      const request = {
        ...redirectRequest(signed(LOGOUT_REQUEST)),
        logout: async () => {
          throw new Error("The session store is down");
        },
      };

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The session store is down",
      );
    });

    it("is answered without a RelayState that only the body has", async function () {
      const request = {
        ...redirectRequest(signed(LOGOUT_REQUEST)),
        body: { RelayState: "https://evil.example" },
      };

      const { redirectedTo } = await authenticate(createStrategy(), request);

      expect(redirectedTo?.searchParams.has("SAMLResponse")).to.equal(true);
      expect(redirectedTo?.searchParams.has("RelayState")).to.equal(false);
    });

    it("is rejected if its RelayState was changed after it was signed", async function () {
      const queryString = signed(`${LOGOUT_REQUEST}&RelayState=idp-state`);
      const request = redirectRequest(queryString.replace("idp-state", "evil-state"));

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "Invalid query signature",
      );
    });

    it("is rejected if the application would read a RelayState that is not signed", async function () {
      const request = redirectRequestWithBrackets(signed(LOGOUT_REQUEST), "RelayState", "evil");

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The parsed query has a RelayState that the query string does not",
      );
    });

    it("is rejected if the application would read a second Signature", async function () {
      const request = redirectRequestWithBrackets(signed(LOGOUT_REQUEST), "Signature", "other");

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The parsed query has a Signature that the query string does not",
      );
    });

    it("is not accepted as unsigned if the application would read a Signature", async function () {
      const request = redirectRequestWithBrackets(LOGOUT_REQUEST, "Signature", "other");

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The parsed query has a Signature that the query string does not",
      );
    });

    it("is rejected if the URL has it in the path, not in a query string", async function () {
      const request = { ...redirectRequest(LOGOUT_REQUEST), url: `/callback&${LOGOUT_REQUEST}` };

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The query string has no SAMLRequest or SAMLResponse parameter",
      );
    });

    it("is accepted unsigned if allowUnsignedRedirectLogout is not set", async function () {
      const request = redirectRequest(`${LOGOUT_REQUEST}&RelayState=idp-state`);

      const { redirectedTo } = await authenticate(createStrategy(), request);

      expect(redirectedTo?.searchParams.has("SAMLResponse")).to.equal(true);
      expect(redirectedTo?.searchParams.get("RelayState")).to.equal("idp-state");
    });

    it("is rejected unsigned under allowUnsignedRedirectLogout: false", async function () {
      const strategy = createStrategy({ allowUnsignedRedirectLogout: false });

      expect(await errorFrom(authenticate(strategy, redirectRequest(LOGOUT_REQUEST)))).to.equal(
        "The query string has no Signature parameter",
      );
    });

    it("is rejected from an issuer that is not idpIssuer", async function () {
      const request = redirectRequest(signed(logoutRequestFrom("https://other.example.com")));

      expect(await errorFrom(authenticate(createStrategy(), request))).to.match(
        /^Unknown SAML issuer/,
      );
    });

    it("is accepted from any issuer under idpIssuer: false", async function () {
      const request = redirectRequest(signed(logoutRequestFrom("https://other.example.com")));

      const { redirectedTo } = await authenticate(createStrategy({ idpIssuer: false }), request);

      expect(redirectedTo?.searchParams.has("SAMLResponse")).to.equal(true);
    });
  });

  describe("Redirect-binding LogoutResponse", function () {
    it("is passed on to the application, and leaves the session alone", async function () {
      const request = redirectRequest(signed(`${LOGOUT_RESPONSE}&RelayState=sp-state`));

      expect(await authenticate(createStrategy(), request)).to.deep.equal({
        passedOn: true,
        sessionEnded: false,
      });
    });

    it("is accepted only once, even after a copy with a second RelayState was rejected", async function () {
      const cacheProvider = new InMemoryCacheProvider();
      await cacheProvider.saveAsync("_logout", new Date().toISOString());
      const strategy = createStrategy({
        cacheProvider,
        validateInResponseTo: ValidateInResponseTo.always,
      });
      const queryString = signed(`${LOGOUT_RESPONSE}&RelayState=sp-state`);
      const copy = redirectRequestWithBrackets(queryString, "RelayState", "evil");

      expect(await errorFrom(authenticate(strategy, copy))).to.equal(
        "The parsed query has a RelayState that the query string does not",
      );
      const { passedOn } = await authenticate(strategy, redirectRequest(queryString));
      expect(passedOn).to.equal(true);
      expect(await errorFrom(authenticate(strategy, redirectRequest(queryString)))).to.equal(
        "InResponseTo is not valid",
      );
    });

    it("is accepted unsigned if allowUnsignedRedirectLogout is not set", async function () {
      const { passedOn } = await authenticate(createStrategy(), redirectRequest(LOGOUT_RESPONSE));

      expect(passedOn).to.equal(true);
    });

    it("is rejected unsigned under allowUnsignedRedirectLogout: false", async function () {
      const strategy = createStrategy({ allowUnsignedRedirectLogout: false });

      expect(await errorFrom(authenticate(strategy, redirectRequest(LOGOUT_RESPONSE)))).to.equal(
        "The query string has no Signature parameter",
      );
    });
  });

  describe("POST-binding LogoutRequest", function () {
    const options = {
      idpCert: POST_CERT,
      idpIssuer: "http://sp.example.com/demo1/metadata.php",
    };

    it("is answered with the RelayState from the body, not from the query string", async function () {
      const request = {
        ...postRequest("SAMLRequest", "logout_request_with_good_signature.xml"),
        url: "/callback?RelayState=evil",
        query: { RelayState: "evil" },
      };

      const { redirectedTo, sessionEnded } = await authenticate(createStrategy(options), request);

      expect(redirectedTo?.searchParams.has("SAMLResponse")).to.equal(true);
      expect(redirectedTo?.searchParams.get("RelayState")).to.equal("idp-state");
      expect(sessionEnded).to.equal(true);
    });

    it("is answered with its RelayState even if the verify function clears the body", async function () {
      const strategy = new SamlStrategy(
        { ...CONFIG, ...options, passReqToCallback: true },
        (_req: Request, profile: Profile | null, done: VerifiedCallback) =>
          signonVerify(profile, done),
        (req: Request, profile: Profile | null, done: VerifiedCallback) => {
          req.body = undefined;
          logoutVerify(profile, done);
        },
      );
      const request = postRequest("SAMLRequest", "logout_request_with_good_signature.xml");
      const user = { name: "ONELOGIN_f92cc1834efc0f73e9c09f482fce80037a6251e7" };

      const { redirectedTo } = await authenticate(strategy, { ...request, user });

      expect(logoutStatus(redirectedTo)).to.equal("urn:oasis:names:tc:SAML:2.0:status:Success");
      expect(redirectedTo?.searchParams.get("RelayState")).to.equal("idp-state");
    });

    it("is rejected if its signature is not valid", async function () {
      const request = postRequest("SAMLRequest", "logout_request_with_bad_signature.xml");

      expect(await errorFrom(authenticate(createStrategy(options), request))).to.equal(
        "Invalid signature on documentElement",
      );
    });
  });

  describe("POST-binding login Response", function () {
    const options: Partial<PassportSamlConstructorConfig> = {
      idpCert: POST_CERT,
      idpIssuer: "https://evil-corp.com",
      audience: false,
      acceptedClockSkewMs: -1, // the assertion has expired
      wantAssertionsSigned: false,
    };

    it("logs in the user that it names", async function () {
      const request = postRequest(
        "SAMLResponse",
        "signatures/valid/response.root-signed.assertion-unsigned.xml",
      );

      const { user } = await authenticate(createStrategy(options), request);

      expect(user).to.deep.equal({ loggedInAs: "vincent.vega@evil-corp.com" });
    });

    it("gives the application the info from the verify function", async function () {
      const strategy = createStrategy(options, {
        signon: (_profile, done) => done(null, { name: "vincent" }, { message: "Welcome back" }),
      });
      const request = postRequest(
        "SAMLResponse",
        "signatures/valid/response.root-signed.assertion-unsigned.xml",
      );

      expect(await authenticate(strategy, request)).to.deep.equal({
        user: { name: "vincent" },
        info: { message: "Welcome back" },
        sessionEnded: false,
      });
    });

    it("does not log in anyone if the verify function finds no user", async function () {
      const strategy = createStrategy(options, {
        signon: (_profile, done) => done(null, undefined, { message: "Unknown user" }),
      });
      const request = postRequest(
        "SAMLResponse",
        "signatures/valid/response.root-signed.assertion-unsigned.xml",
      );

      expect(await authenticate(strategy, request)).to.deep.equal({
        failedWith: 401,
        info: { message: "Unknown user" },
        sessionEnded: false,
      });
    });

    it("does not log in anyone if the verify function returns an error", async function () {
      const request = postRequest(
        "SAMLResponse",
        "signatures/valid/response.root-signed.assertion-unsigned.xml",
      );

      expect(
        await errorFrom(authenticate(createStrategy(options, { signon: failToFindUser }), request)),
      ).to.equal("The user database is down");
    });

    it("is rejected if its signature is not valid", async function () {
      const request = postRequest(
        "SAMLResponse",
        "signatures/invalid/response.root-signed.assertion-unsigned.xml",
      );

      expect(await errorFrom(authenticate(createStrategy(options), request))).to.equal(
        "Invalid document signature",
      );
    });
  });

  describe("a request with two SAML messages", function () {
    const logoutRequest = postRequest("SAMLRequest", "logout_request_with_good_signature.xml");

    it("is rejected if one is in the query string and one is in the body", async function () {
      const request = { ...redirectRequest(signed(LOGOUT_REQUEST)), body: logoutRequest.body };

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The request has more than one SAML message",
      );
    });

    it("is rejected if Express 4 reads `[SAMLRequest]` as a second SAMLRequest", async function () {
      const request = redirectRequestWithBrackets(signed(LOGOUT_REQUEST), "SAMLRequest", "another");

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The request has more than one SAML message",
      );
    });

    it("is rejected if the body has the same parameter twice", async function () {
      const { SAMLRequest } = logoutRequest.body;
      const request = { ...logoutRequest, body: { SAMLRequest: [SAMLRequest, "another"] } };

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The request has more than one SAML message",
      );
    });

    it("is rejected if both are in the body", async function () {
      const request = {
        ...logoutRequest,
        body: { ...logoutRequest.body, SAMLResponse: "another message" },
      };

      expect(await errorFrom(authenticate(createStrategy(), request))).to.equal(
        "The request has more than one SAML message",
      );
    });
  });

  describe("options from MultiSamlStrategy", function () {
    it("accept an unsigned logout if allowUnsignedRedirectLogout is not set", async function () {
      const strategy = createMultiSamlStrategy({});

      const { redirectedTo } = await authenticate(strategy, redirectRequest(LOGOUT_REQUEST));

      expect(redirectedTo?.searchParams.has("SAMLResponse")).to.equal(true);
    });

    it("reject an unsigned logout under allowUnsignedRedirectLogout: false", async function () {
      const strategy = createMultiSamlStrategy({ allowUnsignedRedirectLogout: false });

      expect(await errorFrom(authenticate(strategy, redirectRequest(LOGOUT_REQUEST)))).to.equal(
        "The query string has no Signature parameter",
      );
    });

    it("accept any issuer under idpIssuer: false", async function () {
      const strategy = createMultiSamlStrategy({ idpIssuer: false });
      const request = redirectRequest(signed(logoutRequestFrom("https://other.example.com")));

      const { redirectedTo } = await authenticate(strategy, request);

      expect(redirectedTo?.searchParams.has("SAMLResponse")).to.equal(true);
    });
  });

  describe("options that MultiSamlStrategy inherits from a class", function () {
    class Provider {
      get idpIssuer(): string | undefined {
        return "https://other.example.com";
      }
    }
    const loginStart = { query: {} };

    it("reject a message from another issuer", async function () {
      const request = redirectRequest(signed(LOGOUT_REQUEST));

      expect(
        await errorFrom(authenticate(createMultiSamlStrategy(new Provider()), request)),
      ).to.match(/^Unknown SAML issuer. Expected: https:\/\/other\.example\.com /);
    });

    it("come from the nearest class that sets them", async function () {
      class RenamedProvider extends Provider {
        get idpIssuer() {
          return "https://renamed.example.com";
        }
      }
      const strategy = createMultiSamlStrategy(new RenamedProvider());

      expect(
        await errorFrom(authenticate(strategy, redirectRequest(signed(LOGOUT_REQUEST)))),
      ).to.match(/^Unknown SAML issuer. Expected: https:\/\/renamed\.example\.com /);
    });

    it("leave the constructor's value in place if they are undefined", async function () {
      class ProviderWithoutIssuer {
        get idpIssuer() {
          return undefined;
        }
      }
      const strategy = createMultiSamlStrategy(new ProviderWithoutIssuer());
      const request = redirectRequest(signed(logoutRequestFrom("https://other.example.com")));

      expect(await errorFrom(authenticate(strategy, request))).to.match(
        /^Unknown SAML issuer. Expected: https:\/\/idp\.example\.com /,
      );
    });

    it("apply when a logout starts", async function () {
      class ProviderWithLogoutUrl {
        get logoutUrl() {
          return "https://other.example.com/slo";
        }
      }
      const strategy = createMultiSamlStrategy(new ProviderWithLogoutUrl());

      expect(await startLogout(strategy)).to.match(/^https:\/\/other\.example\.com\/slo\?/);
    });

    it("apply to the metadata", async function () {
      class ProviderWithIssuer {
        get issuer() {
          return "https://other-sp.example.com";
        }
      }
      const strategy = createMultiSamlStrategy(new ProviderWithIssuer());

      expect(await generateMetadata(strategy)).to.contain(
        'entityID="https://other-sp.example.com"',
      );
    });

    it("can be given to the constructor, with an inherited getSamlOptions", async function () {
      class StrategyConfig extends Provider {
        #samlOptions = CONFIG_WITHOUT_IDP_ISSUER;
        get name() {
          return "custom";
        }
        getSamlOptions(
          _req: Request,
          done: StrategyOptionsCallback<PassportSamlConstructorConfig>,
        ) {
          done(null, this.#samlOptions);
        }
      }
      const strategy = new MultiSamlStrategy(new StrategyConfig(), signonVerify, logoutVerify);

      expect(strategy.name).to.equal("custom");
      expect(
        await errorFrom(authenticate(strategy, redirectRequest(signed(LOGOUT_REQUEST)))),
      ).to.match(/^Unknown SAML issuer. Expected: https:\/\/other\.example\.com /);
    });

    it("report that rejectReplayedAssertions needs a shared cacheProvider", async function () {
      class ReplayRejectingProvider {
        get rejectReplayedAssertions() {
          return true;
        }
      }
      const strategy = createMultiSamlStrategy(new ReplayRejectingProvider());

      expect(await errorFrom(authenticate(strategy, loginStart))).to.contain(
        "needs a cacheProvider shared across requests for rejectReplayedAssertions: true",
      );
    });

    it("do not include a getter that is not an option, so it can throw", async function () {
      class ProviderWithTenant extends Provider {
        get tenant(): string {
          throw new Error("The tenant is not loaded");
        }
      }
      const strategy = createMultiSamlStrategy(new ProviderWithTenant());

      const { redirectedTo } = await authenticate(strategy, loginStart);

      expect(redirectedTo?.searchParams.has("SAMLRequest")).to.equal(true);
    });

    it("report the error of a getter that throws", async function () {
      class FailingProvider {
        get idpIssuer(): string {
          throw new Error("The provider is not loaded");
        }
      }
      const strategy = createMultiSamlStrategy(new FailingProvider());

      expect(await errorFrom(authenticate(strategy, loginStart))).to.equal(
        "The provider is not loaded",
      );
      expect(await errorFrom(startLogout(strategy))).to.equal("The provider is not loaded");
      expect(await errorFrom(generateMetadata(strategy))).to.equal("The provider is not loaded");
    });
  });

  it("reports an error from getSamlOptions instead of using the constructor's options", async function () {
    const strategy = new MultiSamlStrategy(
      { ...CONFIG, getSamlOptions: (_req, done) => done(new Error("Unknown provider")) },
      signonVerify,
      logoutVerify,
    );

    expect(await errorFrom(authenticate(strategy, { query: {} }))).to.equal("Unknown provider");
    expect(await errorFrom(startLogout(strategy))).to.equal("Unknown provider");
    expect(await errorFrom(generateMetadata(strategy))).to.equal("Unknown provider");
  });

  it("lets a plain object from getSamlOptions unset an option of the constructor", async function () {
    const url = await startLogout(createMultiSamlStrategy({ logoutUrl: undefined }));

    // Without a logoutUrl, node-saml uses the entryPoint.
    expect(url).to.match(/^https:\/\/idp\.example\.com\/sso\?/);
  });

  it("lets the options of MultiSamlStrategy be an object without a prototype", async function () {
    // `import * as options from "./saml-config.js"` gives an application such an object.
    const options: MultiStrategyConstructorConfig = Object.assign(Object.create(null), CONFIG, {
      getSamlOptions: ((_req, done) => done(null)) as MultiStrategyConfig["getSamlOptions"],
    });
    const strategy = new MultiSamlStrategy(options, signonVerify, logoutVerify);

    const { redirectedTo } = await authenticate(strategy, { query: {} });

    expect(redirectedTo?.href).to.match(/^https:\/\/idp\.example\.com\/sso\?/);
  });

  it("does not change MultiSamlStrategy if the application reuses its options object", async function () {
    const options: MultiStrategyConstructorConfig = {
      ...CONFIG,
      getSamlOptions(_req, done) {
        done(null, { issuer: this.issuer });
      },
    };
    delete options.logoutUrl;
    const strategy = new MultiSamlStrategy(options, signonVerify, logoutVerify);

    options.issuer = "https://other-sp.example.com";
    options.logoutUrl = "https://other.example.com/slo";

    expect(await generateMetadata(strategy)).to.contain('entityID="https://sp.example.com"');
    expect(await startLogout(strategy)).to.match(/^https:\/\/idp\.example\.com\/sso\?/);
  });

  describe("MultiSamlStrategy without options from getSamlOptions", function () {
    it("starts a login with the constructor's options", async function () {
      const { redirectedTo } = await authenticate(createMultiSamlStrategy(), { query: {} });

      expect(redirectedTo?.href).to.match(/^https:\/\/idp\.example\.com\/sso\?/);
    });

    it("starts a logout with the constructor's options", async function () {
      expect(await startLogout(createMultiSamlStrategy())).to.match(
        /^https:\/\/idp\.example\.com\/slo\?/,
      );
    });

    it("generates metadata with the constructor's options", async function () {
      expect(await generateMetadata(createMultiSamlStrategy())).to.contain(
        'entityID="https://sp.example.com"',
      );
    });
  });

  it("generates metadata with its issuer and callbackUrl", function () {
    const metadata = createStrategy().generateServiceProviderMetadata(null);

    expect(metadata).to.contain('entityID="https://sp.example.com"');
    expect(metadata).to.contain('Location="https://sp.example.com/callback"');
  });
});
