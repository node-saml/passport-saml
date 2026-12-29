"use strict";

import { sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { deflateRawSync } from "node:zlib";
import type * as express from "express";
import { expect } from "chai";
import * as sinon from "sinon";
import { MultiSamlStrategy, Strategy as SamlStrategy } from "../src";
import { InMemoryCacheProvider, Profile, SAML, ValidateInResponseTo } from "@node-saml/node-saml";
import {
  RequestWithUser,
  VerifiedCallback,
  VerifyWithoutRequest,
  PassportSamlConfig,
  PassportSamlConstructorConfig,
} from "../src/types";
import { FAKE_CERT } from "./types";

const noop = () => undefined;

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

  describe("authenticate", function () {
    let getAuthorizeFormStub: sinon.SinonStub;
    let getAuthorizeUrlStub: sinon.SinonStub;
    let getLogoutResponseUrlStub: sinon.SinonStub;
    let getLogoutUrlAsyncStub: sinon.SinonStub;
    let validateRedirectAsyncStub: sinon.SinonStub;
    let validatePostResponseAsyncStub: sinon.SinonStub;
    let validatePostRequestAsyncStub: sinon.SinonStub;
    let errorStub: sinon.SinonStub;
    let redirectStub: sinon.SinonStub;
    let successStub: sinon.SinonStub;
    let requestWithUser = {} as unknown as RequestWithUser;
    let requestWithUserGetResponse = {} as unknown as RequestWithUser;
    let requestWithUserPostResponse = {} as unknown as RequestWithUser;
    let requestWithUserPostRequest = {} as unknown as RequestWithUser;
    let logoutSpy: sinon.SinonSpy;

    beforeEach(function () {
      getAuthorizeFormStub = sinon.stub(SAML.prototype, "getAuthorizeFormAsync").resolves();
      getAuthorizeUrlStub = sinon.stub(SAML.prototype, "getAuthorizeUrlAsync").resolves();
      getLogoutResponseUrlStub = sinon.stub(SAML.prototype, "getLogoutResponseUrl");
      getLogoutUrlAsyncStub = sinon.stub(SAML.prototype, "getLogoutUrlAsync").resolves();
      validateRedirectAsyncStub = sinon.stub(SAML.prototype, "validateRedirectAsync").resolves();
      validatePostResponseAsyncStub = sinon
        .stub(SAML.prototype, "validatePostResponseAsync")
        .resolves();
      validatePostRequestAsyncStub = sinon
        .stub(SAML.prototype, "validatePostRequestAsync")
        .resolves();
      errorStub = sinon.stub(SamlStrategy.prototype, "error");
      redirectStub = sinon.stub(SamlStrategy.prototype, "redirect");
      successStub = sinon.stub(SamlStrategy.prototype, "success");
      logoutSpy = sinon.spy();

      requestWithUser = {
        logout: logoutSpy,
        res: { send: noop },
      } as unknown as RequestWithUser;
      requestWithUserGetResponse = {
        query: { SAMLResponse: {} },
        url: "https://www.example.com/?key=value",
        logout: logoutSpy,
        res: { send: noop },
      } as unknown as RequestWithUser;
      requestWithUserPostResponse = {
        body: { SAMLResponse: {} },
        logout: logoutSpy,
        res: { send: noop },
      } as unknown as RequestWithUser;
      requestWithUserPostRequest = {
        body: { SAMLRequest: {} },
        url: "https://www.example.com/?key=value",
        logout: logoutSpy,
        res: { send: noop },
      } as unknown as RequestWithUser;
    });

    afterEach(function () {
      getAuthorizeFormStub.restore();
      getAuthorizeUrlStub.restore();
      getLogoutResponseUrlStub.restore();
      getLogoutUrlAsyncStub.restore();
      validateRedirectAsyncStub.restore();
      validatePostResponseAsyncStub.restore();
      validatePostRequestAsyncStub.restore();
      errorStub.restore();
      redirectStub.restore();
      successStub.restore();
      logoutSpy.resetHistory();
    });

    it("calls getAuthorizeForm when authnRequestBinding is HTTP-POST for login-request", function (done) {
      const strategy = new SamlStrategy(
        {
          authnRequestBinding: "HTTP-POST",
          idpCert: FAKE_CERT,
          issuer: "onesaml_login",
          callbackUrl: "https://www.example.com",
        },
        noop,
        noop,
      );

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUser, {});

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnce(getAuthorizeFormStub);
        done();
      });
    });

    it("calls getAuthorizeForm when authnRequestBinding is not HTTP-POST for logout-request", function (done) {
      const strategy = new SamlStrategy(
        {
          idpCert: FAKE_CERT,
          issuer: "onesaml_login",
          callbackUrl: "https://www.example.com",
        },
        noop,
        noop,
      );

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUser, { samlFallback: "logout-request" });

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnce(getLogoutUrlAsyncStub);
        done();
      });
    });

    it("calls getAuthorizeUrl when authnRequestBinding is not HTTP-POST for login-request", function (done) {
      const strategy = new SamlStrategy(
        { idpCert: FAKE_CERT, issuer: "onesaml_login", callbackUrl: "https://www.example.com" },
        noop,
        noop,
      );

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUser, {});

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnce(getAuthorizeUrlStub);
        sinon.assert.calledOnce(redirectStub);
        done();
      });
    });

    it("passes RelayState from the query string to getAuthorizeUrl for login-request", function (done) {
      const strategy = new SamlStrategy(
        { idpCert: FAKE_CERT, issuer: "onesaml_login", callbackUrl: "https://www.example.com" },
        noop,
        noop,
      );
      requestWithUser.query = { RelayState: "/reports/42" };

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUser, {});

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnceWithMatch(getAuthorizeUrlStub, "/reports/42");
        done();
      });
    });

    it("passes RelayState from the body to getAuthorizeForm when authnRequestBinding is HTTP-POST", function (done) {
      const strategy = new SamlStrategy(
        {
          authnRequestBinding: "HTTP-POST",
          idpCert: FAKE_CERT,
          issuer: "onesaml_login",
          callbackUrl: "https://www.example.com",
        },
        noop,
        noop,
      );
      requestWithUser.body = { RelayState: "/reports/42" };

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUser, {});

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnceWithMatch(getAuthorizeFormStub, "/reports/42");
        done();
      });
    });

    it("returns the IdP's RelayState in the LogoutResponse to an IdP-initiated logout", function (done) {
      const strategy = new SamlStrategy(
        { idpCert: FAKE_CERT, issuer: "onesaml_login", callbackUrl: "https://www.example.com" },
        function (_profile: Profile | null, cb: VerifiedCallback) {
          // for signon
          cb(new Error("Logout shouldn't call signon."));
        },
        function (_profile: Profile | null, cb: VerifiedCallback) {
          // for logout
          if (_profile) {
            cb(null, { name: _profile.nameID });
          }
        },
      );

      validatePostRequestAsyncStub.resolves({
        profile: {
          ID: "ID",
          issuer: "issuer",
          nameID: "some user",
          nameIDFormat: "nameIDFormat",
        },
        loggedOut: true,
      });
      requestWithUserPostRequest.user = { name: "some user" };
      requestWithUserPostRequest.body.RelayState = "idp-relay-state";

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUserPostRequest, {});

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnceWithMatch(
          getLogoutResponseUrlStub,
          sinon.match.any,
          "idp-relay-state",
        );
        done();
      });
    });

    describe("POST-binding logout request", function () {
      const config = {
        idpCert: FAKE_CERT,
        issuer: "onesaml_login",
        callbackUrl: "https://www.example.com",
      };

      beforeEach(function () {
        validatePostRequestAsyncStub.resolves({
          profile: {
            ID: "ID",
            issuer: "issuer",
            nameID: "some user",
            nameIDFormat: "nameIDFormat",
          },
          loggedOut: true,
        });
        requestWithUserPostRequest.user = { name: "some user" };
        requestWithUserPostRequest.body.RelayState = "idp-relay-state";
      });

      it("returns the body's RelayState, where the POST binding carries it, not the query string's", function (done) {
        const strategy = new SamlStrategy(
          config,
          function signonVerify(_profile: Profile | null, cb: VerifiedCallback) {
            cb(new Error("Logout shouldn't call signon."));
          },
          function logoutVerify(profile: Profile | null, cb: VerifiedCallback) {
            cb(null, { name: profile?.nameID });
          },
        );
        requestWithUserPostRequest.query = { RelayState: "https://evil.example" };
        requestWithUserPostRequest.url =
          "https://www.example.com/?RelayState=https%3A%2F%2Fevil.example";

        strategy.authenticate(requestWithUserPostRequest, {});

        setImmediate(() => {
          sinon.assert.notCalled(errorStub);
          sinon.assert.calledOnceWithMatch(
            getLogoutResponseUrlStub,
            sinon.match.any,
            "idp-relay-state",
          );
          done();
        });
      });

      it("returns the RelayState even if a verifier given the request clears the body", function (done) {
        const strategy = new SamlStrategy(
          { ...config, passReqToCallback: true },
          function signonVerify(
            _req: express.Request,
            _profile: Profile | null,
            cb: VerifiedCallback,
          ) {
            cb(new Error("Logout shouldn't call signon."));
          },
          function logoutVerify(
            req: express.Request,
            profile: Profile | null,
            cb: VerifiedCallback,
          ) {
            req.body = undefined;
            cb(null, { name: profile?.nameID });
          },
        );

        strategy.authenticate(requestWithUserPostRequest, {});

        setImmediate(() => {
          sinon.assert.notCalled(errorStub);
          sinon.assert.calledOnceWithMatch(
            getLogoutResponseUrlStub,
            sinon.match.any,
            "idp-relay-state",
          );
          sinon.assert.calledOnce(logoutSpy);
          done();
        });
      });
    });

    it("determines that logout was unsuccessful where user doesn't match, POST", function (done) {
      const strategy = new SamlStrategy(
        {
          idpCert: FAKE_CERT,
          passReqToCallback: true,
          issuer: "onesaml_login",
          callbackUrl: "https://www.example.com",
        },
        function (req: express.Request, _profile: Profile | null, cb: VerifiedCallback) {
          // for signon
          cb(new Error("Logout shouldn't call signon."));
        },
        function (req: express.Request, _profile: Profile | null, cb: VerifiedCallback) {
          // for logout
          if (_profile) {
            cb(null, { name: _profile.nameID });
          }
        },
      );

      validatePostResponseAsyncStub.resolves({
        profile: {
          ID: "ID",
          issuer: "issuer",
          nameID: "some other user",
          nameIDFormat: "nameIDFormat",
        },
        loggedOut: true,
      });

      // Pretend we already loaded a users session from a cookie or something
      // by calling `strategy.authenticate` when the request comes in
      requestWithUserPostResponse.user = {
        name: "some user",
      };

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUserPostResponse, {});

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnceWithMatch(
          getLogoutResponseUrlStub,
          sinon.match.any,
          sinon.match.any,
          sinon.match.any,
          false,
          sinon.match.func,
        );
        sinon.assert.calledOnce(getLogoutResponseUrlStub);
        sinon.assert.calledOnce(logoutSpy);
        done();
      });
    });

    it("determines that logout was successful where user matches, GET", function (done) {
      const strategy = new SamlStrategy(
        { idpCert: FAKE_CERT, issuer: "onesaml_login", callbackUrl: "https://www.example.com" },
        function (_profile: Profile | null, cb: VerifiedCallback) {
          // for signon
          cb(new Error("Logout shouldn't call signon."));
        },
        function (_profile: Profile | null, cb: VerifiedCallback) {
          // for logout
          if (_profile) {
            cb(null, { name: _profile.nameID });
          }
        },
      );

      validateRedirectAsyncStub.resolves({
        profile: {
          ID: "ID",
          issuer: "issuer",
          nameID: "some user",
          nameIDFormat: "nameIDFormat",
        },
        loggedOut: true,
      });

      // Pretend we already loaded a users session from a cookie or something
      // by calling `strategy.authenticate` when the request comes in
      requestWithUserGetResponse.user = {
        name: "some user",
      };

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUserGetResponse, {});

      getLogoutResponseUrlStub.yields(null, requestWithUserGetResponse.url);

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnceWithMatch(
          getLogoutResponseUrlStub,
          sinon.match.any,
          sinon.match.any,
          sinon.match.any,
          true,
          sinon.match.func,
        );
        sinon.assert.calledOnce(getLogoutResponseUrlStub);
        sinon.assert.calledOnceWithMatch(redirectStub, requestWithUserGetResponse.url);
        sinon.assert.calledOnce(logoutSpy);
        done();
      });
    });

    it("determines that signon was successful where user matches, POST", function (done) {
      const strategy = new SamlStrategy(
        { idpCert: FAKE_CERT, issuer: "onesaml_login", callbackUrl: "https://www.example.com" },
        function (_profile: Profile | null, cb: VerifiedCallback) {
          // for signon
          if (_profile) {
            cb(null, { name: _profile.nameID });
          }
        },
        function (_profile: Profile | null, cb: VerifiedCallback) {
          // for logout
          cb(new Error("Signon shouldn't call logout."));
        },
      );

      validatePostRequestAsyncStub.resolves({
        profile: {
          ID: "ID",
          issuer: "issuer",
          nameID: "some user",
          nameIDFormat: "nameIDFormat",
        },
      });

      // Pretend we already loaded a users session from a cookie or something
      // by calling `strategy.authenticate` when the request comes in
      requestWithUserPostRequest.user = {
        name: "some user",
      };

      // This returns immediately, but calls async functions; need to turn event loop
      strategy.authenticate(requestWithUserPostRequest, {});

      setImmediate(() => {
        sinon.assert.notCalled(errorStub);
        sinon.assert.calledOnceWithMatch(successStub, requestWithUserPostRequest.user, undefined);
        done();
      });
    });
  });

  describe("incoming logout messages", function () {
    // Resolves to the URL the user is redirected to, or to `undefined` if the request is passed on.
    function receive(
      request: object,
      options: Partial<PassportSamlConstructorConfig> & { idpCert: string },
      useMultiSamlStrategy = false,
    ) {
      return new Promise<URL>((resolve, reject) => {
        const config = {
          callbackUrl: "https://sp.example.com/callback",
          issuer: "https://sp.example.com",
          entryPoint: "https://idp.example.com/sso",
          logoutUrl: "https://idp.example.com/slo",
          idpIssuer: "https://idp.example.com",
          validateInResponseTo: ValidateInResponseTo.never,
          rejectReplayedAssertions: false,
          ...options,
        };
        const signonVerify = (_profile: Profile | null, done: VerifiedCallback) =>
          done(new Error("Logout shouldn't call signon."));
        const logoutVerify = (profile: Profile | null, done: VerifiedCallback) =>
          done(null, { name: profile?.nameID });
        const strategy = useMultiSamlStrategy
          ? new MultiSamlStrategy(
              { getSamlOptions: (_req, done) => done(null, config) },
              signonVerify,
              logoutVerify,
            )
          : new SamlStrategy(config, signonVerify, logoutVerify);
        strategy.redirect = (url) => resolve(new URL(url));
        strategy.pass = () => resolve(undefined as never);
        strategy.error = reject;
        strategy.authenticate(
          {
            user: { name: "some user" },
            logout: (done: () => void) => done(),
            ...request,
          } as never,
          {},
        );
      });
    }

    async function rejection(result: Promise<unknown>) {
      return result.then(
        () => "not rejected",
        (err: Error) => err.message,
      );
    }

    describe("Redirect-binding logout", function () {
      const namespaces =
        'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"';

      function encode(parameter: "SAMLRequest" | "SAMLResponse", xml: string, relayState?: string) {
        const message = encodeURIComponent(deflateRawSync(xml).toString("base64"));
        return relayState == null
          ? `${parameter}=${message}`
          : `${parameter}=${message}&RelayState=${encodeURIComponent(relayState)}`;
      }

      function logoutQuery(relayState?: string) {
        const xml = `<samlp:LogoutRequest ${namespaces} ID="_request" Version="2.0" IssueInstant="${new Date().toISOString()}"><saml:Issuer>https://idp.example.com</saml:Issuer><saml:NameID>some user</saml:NameID></samlp:LogoutRequest>`;
        return encode("SAMLRequest", xml, relayState);
      }

      function logoutResponseQuery(relayState?: string) {
        const xml = `<samlp:LogoutResponse ${namespaces} ID="_response" Version="2.0" IssueInstant="${new Date().toISOString()}" InResponseTo="_logout"><saml:Issuer>https://idp.example.com</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status></samlp:LogoutResponse>`;
        return encode("SAMLResponse", xml, relayState);
      }

      function signed(query: string) {
        const sigAlg = encodeURIComponent("http://www.w3.org/2001/04/xmldsig-more#rsa-sha256");
        const octets = `${query}&SigAlg=${sigAlg}`;
        const idpKey = readFileSync("./test/static/acme_tools_com.key", "utf-8");
        const signature = sign("sha256", Buffer.from(octets), idpKey).toString("base64");
        return `${octets}&Signature=${encodeURIComponent(signature)}`;
      }

      function receiveLogout(
        queryString: string,
        { request = {}, options = {}, useMultiSamlStrategy = false } = {},
      ) {
        const query = Object.fromEntries(new URLSearchParams(queryString));
        const idpCert = readFileSync("./test/static/acme_tools_com.cert", "utf-8");
        return receive(
          { url: `/logout/callback?${queryString}`, query, ...request },
          { idpCert, ...options },
          useMultiSamlStrategy,
        );
      }

      it("is answered with its RelayState", async function () {
        // `'` is signed as it is, but a URL parser escapes it.
        const url = await receiveLogout(signed(logoutQuery("idp's state")));

        expect(url.href).to.match(/^https:\/\/idp\.example\.com\/slo\?SAMLResponse=/);
        expect(url.searchParams.get("RelayState")).to.equal("idp's state");
      });

      it("is answered without a RelayState that only the body has", async function () {
        const url = await receiveLogout(signed(logoutQuery()), {
          request: { body: { RelayState: "https://evil.example" } },
        });

        expect(url.searchParams.has("SAMLResponse")).to.equal(true);
        expect(url.searchParams.has("RelayState")).to.equal(false);
      });

      it("is rejected if its RelayState was changed after it was signed", async function () {
        const queryString = signed(logoutQuery("idp-state")).replace("idp-state", "evil-state");

        expect(await rejection(receiveLogout(queryString))).to.equal("Invalid query signature");
      });

      it("is rejected if the application's parser read a RelayState that is not signed", async function () {
        // Express 4 reads `[RelayState]` as `RelayState`.
        const queryString = `${signed(logoutQuery())}&[RelayState]=https://evil.example`;
        const query = { SAMLRequest: "request", RelayState: "https://evil.example" };

        expect(await rejection(receiveLogout(queryString, { request: { query } }))).to.equal(
          "The parsed query has a RelayState that the query string does not",
        );
      });

      it("is rejected if the application's parser read a Signature that is in brackets", async function () {
        // Express 4 reads `[Signature]` as `Signature`.
        for (const [queryString, Signature] of [
          [logoutQuery(), "other"],
          [signed(logoutQuery()), ["signature", "other"]],
        ]) {
          const request = { query: { SAMLRequest: "request", Signature } };

          expect(
            await rejection(receiveLogout(`${queryString}&[Signature]=other`, { request })),
          ).to.equal("The parsed query has a Signature that the query string does not");
        }
      });

      it("is accepted unsigned if allowUnsignedRedirectLogout is not set", async function () {
        const url = await receiveLogout(logoutQuery("idp-state"));

        expect(url.searchParams.has("SAMLResponse")).to.equal(true);
        expect(url.searchParams.get("RelayState")).to.equal("idp-state");
      });

      it("is treated the same by MultiSamlStrategy", async function () {
        const useMultiSamlStrategy = true;
        const url = await receiveLogout(logoutQuery("idp-state"), {
          useMultiSamlStrategy,
          options: { idpIssuer: false },
        });
        const refused = receiveLogout(logoutQuery(), {
          useMultiSamlStrategy,
          options: { allowUnsignedRedirectLogout: false },
        });

        expect(url.searchParams.get("RelayState")).to.equal("idp-state");
        expect(await rejection(refused)).to.equal("The query string has no Signature parameter");
      });

      it("is rejected unsigned under allowUnsignedRedirectLogout: false", async function () {
        const options = { allowUnsignedRedirectLogout: false };

        expect(await rejection(receiveLogout(logoutQuery(), { options }))).to.equal(
          "The query string has no Signature parameter",
        );
      });

      it("is rejected from another issuer, and accepted under idpIssuer: false", async function () {
        const queryString = signed(logoutQuery());

        expect(
          await rejection(receiveLogout(queryString, { options: { idpIssuer: "https://other" } })),
        ).to.match(/^Unknown SAML issuer/);
        const url = await receiveLogout(queryString, { options: { idpIssuer: false } });
        expect(url.searchParams.has("SAMLResponse")).to.equal(true);
      });

      describe("LogoutResponse", function () {
        it("is passed on to the application if it is signed", async function () {
          expect(await receiveLogout(signed(logoutResponseQuery("sp-state")))).to.equal(undefined);
        });

        it("is rejected if the application would read a RelayState that is not signed", async function () {
          const queryString = `${signed(logoutResponseQuery("sp-state"))}&[RelayState]=evil`;
          // How Express 4 reads both parameters.
          const query = { SAMLResponse: "response", RelayState: ["sp-state", "evil"] };

          expect(await rejection(receiveLogout(queryString, { request: { query } }))).to.equal(
            "The parsed query has a RelayState that the query string does not",
          );
        });

        it("is still accepted after a copy with a changed RelayState was rejected", async function () {
          const cacheProvider = new InMemoryCacheProvider();
          await cacheProvider.saveAsync("_logout", new Date().toISOString());
          const options = { cacheProvider, validateInResponseTo: ValidateInResponseTo.always };
          const queryString = signed(logoutResponseQuery("sp-state"));
          const query = { SAMLResponse: "response", RelayState: ["sp-state", "evil"] };
          const changed = `${queryString}&[RelayState]=evil`;

          expect(await rejection(receiveLogout(changed, { request: { query }, options }))).to.equal(
            "The parsed query has a RelayState that the query string does not",
          );
          expect(await receiveLogout(queryString, { options })).to.equal(undefined);
          expect(await rejection(receiveLogout(queryString, { options }))).to.equal(
            "InResponseTo is not valid",
          );
        });

        it("is rejected unsigned only under allowUnsignedRedirectLogout: false", async function () {
          const options = { allowUnsignedRedirectLogout: false };

          expect(await receiveLogout(logoutResponseQuery())).to.equal(undefined);
          expect(await rejection(receiveLogout(logoutResponseQuery(), { options }))).to.equal(
            "The query string has no Signature parameter",
          );
        });
      });
    });

    it("answers a signed POST-binding logout request with its RelayState", async function () {
      const message = readFileSync("./test/static/logout_request_with_good_signature.xml");
      const url = await receive(
        {
          url: "/logout/callback",
          query: {},
          body: { SAMLRequest: message.toString("base64"), RelayState: "idp-state" },
        },
        { idpCert: readFileSync("./test/static/cert.pem", "utf-8"), idpIssuer: false },
      );

      expect(url.searchParams.has("SAMLResponse")).to.equal(true);
      expect(url.searchParams.get("RelayState")).to.equal("idp-state");
    });
  });

  describe("logout", function () {
    let getLogoutUrlAsyncStub: sinon.SinonStub;

    beforeEach(function () {
      getLogoutUrlAsyncStub = sinon.stub(SAML.prototype, "getLogoutUrlAsync").resolves();
    });

    afterEach(function () {
      getLogoutUrlAsyncStub.restore();
    });

    it("should call through to get logout URL", function () {
      new SamlStrategy(
        { idpCert: FAKE_CERT, issuer: "onesaml_login", callbackUrl: "https://www.example.com" },
        noop,
        noop,
      ).logout(
        {
          // @ts-expect-error `string` isn't valid for `query`
          query: "",
        },
        noop,
      );
      sinon.assert.calledOnce(getLogoutUrlAsyncStub);
    });

    it("should pass RelayState through to get logout URL", function () {
      new SamlStrategy(
        { idpCert: FAKE_CERT, issuer: "onesaml_login", callbackUrl: "https://www.example.com" },
        noop,
        noop,
      ).logout({ query: { RelayState: "/goodbye" } } as unknown as RequestWithUser, noop);
      sinon.assert.calledOnceWithMatch(getLogoutUrlAsyncStub, sinon.match.any, "/goodbye");
    });
  });

  describe("generateServiceProviderMetadata", function () {
    let generateServiceProviderMetadataStub: sinon.SinonStub;

    beforeEach(function () {
      generateServiceProviderMetadataStub = sinon.stub(
        SAML.prototype,
        "generateServiceProviderMetadata",
      );
    });

    afterEach(function () {
      generateServiceProviderMetadataStub.restore();
    });

    it("should call through to generate metadata", function () {
      const samlConfig: PassportSamlConfig = {
        idpCert: FAKE_CERT,
        issuer: "onesaml_login",
        callbackUrl: "https://www.example.com",
      };
      const signonVerify: VerifyWithoutRequest = function (): void {
        throw Error("This shouldn't be called to generate metadata");
      };

      const logoutVerify: VerifyWithoutRequest = function (): void {
        throw Error("This shouldn't be called to generate metadata");
      };
      new SamlStrategy(samlConfig, signonVerify, logoutVerify).generateServiceProviderMetadata("");
      sinon.assert.calledOnce(generateServiceProviderMetadataStub);
    });
  });
});
