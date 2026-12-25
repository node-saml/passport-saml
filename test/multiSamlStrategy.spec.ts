"use strict";
import * as express from "express";
import { Strategy } from "passport-strategy";
import * as sinon from "sinon";
import { expect } from "chai";
import { MultiSamlStrategy, AbstractStrategy } from "../src";
import { InMemoryCacheProvider, SAML, ValidateInResponseTo } from "@node-saml/node-saml";
import {
  MultiStrategyConfig,
  RequestWithUser,
  StrategyOptionsCallback,
  PassportSamlConfig,
} from "../src/types";
import * as assert from "assert";
import { FAKE_CERT } from "./types";

const noop = () => undefined;

describe("MultiSamlStrategy()", function () {
  it("extends passport Strategy", function () {
    function getSamlOptions() {
      return {};
    }
    const strategy = new MultiSamlStrategy({ getSamlOptions }, noop, noop);
    expect(strategy).to.be.an.instanceOf(AbstractStrategy);
    expect(strategy).to.be.an.instanceOf(Strategy);
  });

  it("does not require any properties in the SamlOptionsCallback", function () {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars
    const getSamlOptions: StrategyOptionsCallback = (err, samlOptions) => {
      // do nothing; the return type is void
    };

    getSamlOptions(null, {});
  });

  it("throws if wrong finder is provided", function () {
    function createStrategy() {
      return new MultiSamlStrategy({} as MultiStrategyConfig, noop, noop);
    }
    assert.throws(createStrategy);
  });

  describe("authenticate", function () {
    beforeEach(function () {
      this.superAuthenticateStub = sinon.stub(AbstractStrategy.prototype, "authenticate");
    });

    afterEach(function () {
      this.superAuthenticateStub.restore();
    });

    it("calls super with request and auth options", function (done) {
      const superAuthenticateStub = this.superAuthenticateStub;
      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        try {
          fn(null, {
            idpCert: FAKE_CERT,
            issuer: "onesaml_login",
            callbackUrl: "https://www.example.com",
          });
          sinon.assert.calledOnce(superAuthenticateStub);
          done();
        } catch (err2) {
          done(err2);
        }
      }

      const strategy = new MultiSamlStrategy(
        {
          getSamlOptions,
        },
        noop,
        noop,
      );
      // @ts-expect-error `authenticate` expects a request object
      strategy.authenticate("random", "random");
    });

    it("passes options on to saml strategy", function (done) {
      const passportOptions = {
        passReqToCallback: true,
        getSamlOptions: function (req: express.Request, fn: StrategyOptionsCallback) {
          try {
            fn(null, {
              idpCert: FAKE_CERT,
              issuer: "onesaml_login",
              callbackUrl: "https://www.example.com",
            });
            expect(strategy._passReqToCallback).to.equal(true);
            done();
          } catch (err2) {
            done(err2);
          }
        },
      };

      const strategy = new MultiSamlStrategy(passportOptions, noop, noop);
      // @ts-expect-error `authenticate` expects a request object
      strategy.authenticate("random", "random");
    });

    it("uses given options to setup internal saml provider", function (done) {
      const superAuthenticateStub = this.superAuthenticateStub;
      const samlOptions: PassportSamlConfig = {
        issuer: "http://foo.issuer",
        callbackUrl: "http://foo.callback",
        idpCert: "deadbeef",
        logoutCallbackUrl: "http://lvh/saml/callback",

        acceptedClockSkewMs: -1,
        identifierFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        logoutUrl: "http://foo.slo",
        signatureAlgorithm: "sha256",
      };

      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        try {
          fn(null, samlOptions);
          sinon.assert.calledOnce(superAuthenticateStub);
          superAuthenticateStub.calledWith(
            Object.assign({}, { cacheProvider: "mock cache provider" }, samlOptions),
          );
          done();
        } catch (err2) {
          done(err2);
        }
      }

      const strategy = new MultiSamlStrategy(
        // @ts-expect-error `cacheProvider` expects a `CacheProvider` object
        { getSamlOptions, cacheProvider: "mock cache provider" },
        noop,
        noop,
      );
      // @ts-expect-error `authenticate` expects a request object
      strategy.authenticate("random", "random");
    });

    it("passes an error from the SAML constructor to error() when getSamlOptions calls back later", function (done) {
      const superAuthenticateStub = this.superAuthenticateStub;
      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        // Calls back from its own callback, as a database driver would, with no `idpCert`
        setImmediate(() =>
          fn(null, { issuer: "onesaml_login", callbackUrl: "https://www.example.com" }),
        );
      }

      const strategy = new MultiSamlStrategy({ getSamlOptions }, noop, noop);
      sinon.stub(strategy, "error").callsFake((err: Error) => {
        try {
          expect(err.message).to.equal("idpCert is required");
          sinon.assert.notCalled(superAuthenticateStub);
          done();
        } catch (err2) {
          done(err2);
        }
      });
      // @ts-expect-error `authenticate` expects a request object
      strategy.authenticate("random", "random");
    });
  });

  describe("authorize", function () {
    let getAuthorizeFormStub: sinon.SinonStub;
    let getAuthorizeUrlStub: sinon.SinonStub;
    let errorStub: sinon.SinonStub;

    beforeEach(function () {
      getAuthorizeFormStub = sinon.stub(SAML.prototype, "getAuthorizeFormAsync").resolves();
      getAuthorizeUrlStub = sinon.stub(SAML.prototype, "getAuthorizeUrlAsync").resolves();
      errorStub = sinon.stub(MultiSamlStrategy.prototype, "error");
    });

    afterEach(function () {
      getAuthorizeFormStub.restore();
      getAuthorizeUrlStub.restore();
      errorStub.restore();
    });

    it("calls getAuthorizeForm when authnRequestBinding is HTTP-POST", function () {
      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        fn(null, {
          authnRequestBinding: "HTTP-POST",
          idpCert: FAKE_CERT,
          issuer: "onesaml_login",
          callbackUrl: "https://www.example.com",
        });
      }
      const strategy = new MultiSamlStrategy({ getSamlOptions }, noop, noop);
      strategy.authenticate({} as RequestWithUser, {});
      sinon.assert.notCalled(errorStub);
      sinon.assert.calledOnce(getAuthorizeFormStub);
    });

    it("calls getAuthorizeUrl when authnRequestBinding is not HTTP-POST", function () {
      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        fn(null, {
          idpCert: FAKE_CERT,
          issuer: "onesaml_login",
          callbackUrl: "https://www.example.com",
        });
      }
      const strategy = new MultiSamlStrategy({ getSamlOptions }, noop, noop);
      strategy.authenticate({} as RequestWithUser, {});
      sinon.assert.notCalled(errorStub);
      sinon.assert.calledOnce(getAuthorizeUrlStub);
    });
  });

  describe("logout", function () {
    beforeEach(function () {
      this.superLogoutMock = sinon.stub(AbstractStrategy.prototype, "logout");
    });

    afterEach(function () {
      this.superLogoutMock.restore();
    });

    it("calls super with request and auth options", function (done) {
      const superLogoutMock = this.superLogoutMock;
      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        try {
          fn(null, {
            idpCert: FAKE_CERT,
            issuer: "onesaml_login",
            callbackUrl: "https://www.example.com",
          });
          sinon.assert.calledOnce(superLogoutMock);
          done();
        } catch (err2) {
          done(err2);
        }
      }

      const strategy = new MultiSamlStrategy({ getSamlOptions }, noop, noop);
      // @ts-expect-error `logout` expects a request object
      strategy.logout("random", "random");
    });

    it("passes options on to saml strategy", function (done) {
      const passportOptions = {
        passReqToCallback: true,
        getSamlOptions: function (req: express.Request, fn: StrategyOptionsCallback) {
          try {
            fn(null, {
              idpCert: FAKE_CERT,
              issuer: "onesaml_login",
              callbackUrl: "https://www.example.com",
            });
            expect(strategy._passReqToCallback).to.equal(true);
            done();
          } catch (err2) {
            done(err2);
          }
        },
      };

      const strategy = new MultiSamlStrategy(passportOptions, noop, noop);
      // @ts-expect-error `logout` expects a request object
      strategy.logout("random", "random");
    });

    it("uses given options to setup internal saml provider", function (done) {
      const superLogoutMock = this.superLogoutMock;
      const samlOptions: PassportSamlConfig = {
        issuer: "http://foo.issuer",
        callbackUrl: "http://foo.callback",
        authnRequestBinding: "HTTP-POST",
        idpCert: "deadbeef",
        logoutCallbackUrl: "http://lvh/saml/callback",
        acceptedClockSkewMs: -1,
        identifierFormat: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
        logoutUrl: "http://foo.slo",
        signatureAlgorithm: "sha256",
      };

      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        try {
          fn(null, samlOptions);
          sinon.assert.calledOnce(superLogoutMock);
          superLogoutMock.calledWith(Object.assign({}, samlOptions));
          done();
        } catch (err2) {
          done(err2);
        }
      }

      const strategy = new MultiSamlStrategy({ getSamlOptions }, noop, noop);
      // @ts-expect-error `logout` expects a request object
      strategy.logout("random", sinon.spy());
    });

    it("passes an error from the SAML constructor to the callback when getSamlOptions calls back later", function (done) {
      const superLogoutMock = this.superLogoutMock;
      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        // Calls back from its own callback, as a database driver would, with no `idpCert`
        setImmediate(() =>
          fn(null, { issuer: "onesaml_login", callbackUrl: "https://www.example.com" }),
        );
      }

      const strategy = new MultiSamlStrategy({ getSamlOptions }, noop, noop);
      // @ts-expect-error `logout` expects a request object
      strategy.logout("random", function (error) {
        try {
          expect(error?.message).to.equal("idpCert is required");
          sinon.assert.notCalled(superLogoutMock);
          done();
        } catch (err2) {
          done(err2);
        }
      });
    });
  });

  describe("generateServiceProviderMetadata", function () {
    beforeEach(function () {
      this.superGenerateServiceProviderMetadata = sinon
        .stub(SAML.prototype, "generateServiceProviderMetadata")
        .returns("My Metadata Result");
    });

    afterEach(function () {
      this.superGenerateServiceProviderMetadata.restore();
    });

    it("calls super with request and generateServiceProviderMetadata options", function (done) {
      const superGenerateServiceProviderMetadata = this.superGenerateServiceProviderMetadata;
      function getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
        try {
          fn(null, {
            idpCert: FAKE_CERT,
            issuer: "onesaml_login",
            callbackUrl: "https://www.example.com",
          });
          sinon.assert.calledOnce(superGenerateServiceProviderMetadata);
          superGenerateServiceProviderMetadata.calledWith("bar", "baz");
          expect(req).to.equal("foo");
          done();
        } catch (err2) {
          done(err2);
        }
      }

      const strategy = new MultiSamlStrategy({ getSamlOptions }, noop, noop);
      // @ts-expect-error `generateServiceProviderMetadata` expects a request object
      strategy.generateServiceProviderMetadata("foo", "bar", "baz", noop);
    });

    it("passes options on to saml strategy", function (done) {
      const passportOptions: MultiStrategyConfig = {
        passReqToCallback: true,

        getSamlOptions: function (req: express.Request, fn: StrategyOptionsCallback) {
          try {
            fn(null, {
              idpCert: FAKE_CERT,
              issuer: "onesaml_login",
              callbackUrl: "https://www.example.com",
            });
            expect(strategy._passReqToCallback).to.equal(true);
            done();
          } catch (err2) {
            done(err2);
          }
        },
      };

      const strategy = new MultiSamlStrategy(passportOptions, noop, noop);
      // @ts-expect-error `generateServiceProviderMetadata` expects a request object
      strategy.generateServiceProviderMetadata("foo", "bar", "baz", noop);
    });

    it("should pass error to callback function", function (done) {
      const passportOptions = {
        getSamlOptions: function (req: express.Request, fn: StrategyOptionsCallback) {
          fn(new Error("My error"));
        },
      };

      const strategy = new MultiSamlStrategy(passportOptions, noop, noop);
      // @ts-expect-error `generateServiceProviderMetadata` expects a request object
      strategy.generateServiceProviderMetadata("foo", "bar", "baz", function (error) {
        try {
          expect(error?.message).to.equal("My error");
          done();
        } catch (err2) {
          done(err2);
        }
      });
    });

    it("should pass a SAML constructor error to callback function when getSamlOptions calls back later", function (done) {
      const superGenerateServiceProviderMetadata = this.superGenerateServiceProviderMetadata;
      const passportOptions = {
        getSamlOptions: function (req: express.Request, fn: StrategyOptionsCallback) {
          // Calls back from its own callback, as a database driver would, with no `idpCert`
          setImmediate(() =>
            fn(null, { issuer: "onesaml_login", callbackUrl: "https://www.example.com" }),
          );
        },
      };

      const strategy = new MultiSamlStrategy(passportOptions, noop, noop);
      // @ts-expect-error `generateServiceProviderMetadata` expects a request object
      strategy.generateServiceProviderMetadata("foo", "bar", "baz", function (error, result) {
        try {
          expect(error?.message).to.equal("idpCert is required");
          expect(result).to.equal(undefined);
          sinon.assert.notCalled(superGenerateServiceProviderMetadata);
          done();
        } catch (err2) {
          done(err2);
        }
      });
    });

    it("should pass a metadata error to callback function", function (done) {
      this.superGenerateServiceProviderMetadata.throws(new Error("My metadata error"));
      const passportOptions = {
        getSamlOptions: function (req: express.Request, fn: StrategyOptionsCallback) {
          setImmediate(() =>
            fn(null, {
              idpCert: FAKE_CERT,
              issuer: "onesaml_login",
              callbackUrl: "https://www.example.com",
            }),
          );
        },
      };

      const strategy = new MultiSamlStrategy(passportOptions, noop, noop);
      // @ts-expect-error `generateServiceProviderMetadata` expects a request object
      strategy.generateServiceProviderMetadata("foo", "bar", "baz", function (error) {
        try {
          expect(error?.message).to.equal("My metadata error");
          done();
        } catch (err2) {
          done(err2);
        }
      });
    });

    it("should pass result to callback function", function (done) {
      const passportOptions = {
        getSamlOptions: function (req: express.Request, fn: StrategyOptionsCallback) {
          fn(null, {
            idpCert: FAKE_CERT,
            issuer: "onesaml_login",
            callbackUrl: "https://www.example.com",
          });
        },
      };

      const strategy = new MultiSamlStrategy(passportOptions, noop, noop);
      strategy.generateServiceProviderMetadata(
        // @ts-expect-error `generateServiceProviderMetadata` expects a request object
        "foo",
        "bar",
        "baz",
        function (error, result) {
          try {
            expect(result).to.equal("My Metadata Result");
            done();
          } catch (err2) {
            done(err2);
          }
        },
      );
    });

    it("does not call the callback a second time when it throws", function () {
      const passportOptions = {
        // Calls back synchronously, so the callback's error propagates to this test
        getSamlOptions: function (req: express.Request, fn: StrategyOptionsCallback) {
          fn(null, {
            idpCert: FAKE_CERT,
            issuer: "onesaml_login",
            callbackUrl: "https://www.example.com",
          });
        },
      };
      const callback = sinon.stub().throws(new Error("My callback error"));

      const strategy = new MultiSamlStrategy(passportOptions, noop, noop);
      expect(() =>
        // @ts-expect-error `generateServiceProviderMetadata` expects a request object
        strategy.generateServiceProviderMetadata("foo", "bar", "baz", callback),
      ).to.throw("My callback error");
      sinon.assert.calledOnceWithExactly(callback, null, "My Metadata Result");
    });
  });

  describe("options inherited from a class", function () {
    const requiredOptions = {
      idpCert: FAKE_CERT,
      issuer: "onesaml_login",
      callbackUrl: "https://www.example.com",
    };
    class Provider {
      get idpIssuer(): string | undefined {
        return "https://idp.example.com";
      }
    }
    const loginStart = { query: {}, body: {} } as unknown as RequestWithUser;
    let authenticateStub: sinon.SinonStub;
    let logoutStub: sinon.SinonStub;
    let metadataStub: sinon.SinonStub;

    beforeEach(function () {
      authenticateStub = sinon.stub(AbstractStrategy.prototype, "authenticate");
      logoutStub = sinon.stub(AbstractStrategy.prototype, "logout");
      metadataStub = sinon.stub(SAML.prototype, "generateServiceProviderMetadata").returns("");
    });

    afterEach(function () {
      authenticateStub.restore();
      logoutStub.restore();
      metadataStub.restore();
    });

    function createStrategy(
      samlOptions: Partial<PassportSamlConfig>,
      constructorOptions: Partial<PassportSamlConfig> = {},
    ) {
      return new MultiSamlStrategy(
        {
          ...requiredOptions,
          ...constructorOptions,
          getSamlOptions: (req, fn) => fn(null, samlOptions),
        },
        noop,
        noop,
      );
    }

    it("uses those from getSamlOptions to authenticate", function () {
      createStrategy(new Provider()).authenticate(loginStart, {});

      const { options } = authenticateStub.firstCall.thisValue._saml;
      expect(options.idpIssuer).to.equal("https://idp.example.com");
    });

    it("uses the value of the nearest class", function () {
      class RenamedProvider extends Provider {
        get idpIssuer() {
          return "https://renamed.example.com";
        }
      }
      createStrategy(new RenamedProvider()).authenticate(loginStart, {});

      const { options } = authenticateStub.firstCall.thisValue._saml;
      expect(options.idpIssuer).to.equal("https://renamed.example.com");
    });

    it("uses those from getSamlOptions to log out", function () {
      createStrategy(new Provider()).logout(loginStart, noop);

      const { options } = logoutStub.firstCall.thisValue._saml;
      expect(options.idpIssuer).to.equal("https://idp.example.com");
    });

    it("uses those from getSamlOptions to generate metadata", function () {
      createStrategy(new Provider()).generateServiceProviderMetadata(loginStart, null, null, noop);

      const { options } = metadataStub.firstCall.thisValue;
      expect(options.idpIssuer).to.equal("https://idp.example.com");
    });

    it("uses those given to the constructor", function () {
      class StrategyConfig extends Provider {
        get name() {
          return "custom";
        }
        get passReqToCallback() {
          return true;
        }
        getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
          fn(null, requiredOptions);
        }
      }
      const strategy = new MultiSamlStrategy(new StrategyConfig(), noop, noop);
      strategy.authenticate(loginStart, {});

      expect(strategy.name).to.equal("custom");
      expect(strategy._passReqToCallback).to.equal(true);
      const { options } = authenticateStub.firstCall.thisValue._saml;
      expect(options.idpIssuer).to.equal("https://idp.example.com");
    });

    it("calls an inherited method on the instance it comes from", function () {
      class ProviderWithIds extends Provider {
        #prefix = "_custom";
        generateUniqueId() {
          return `${this.#prefix}_id`;
        }
      }
      createStrategy(new ProviderWithIds()).authenticate(loginStart, {});

      const { options } = authenticateStub.firstCall.thisValue._saml;
      expect(options.generateUniqueId()).to.equal("_custom_id");
    });

    it("calls an inherited getSamlOptions on the instance it comes from", function () {
      class StrategyConfig {
        #samlOptions = requiredOptions;
        getSamlOptions(req: express.Request, fn: StrategyOptionsCallback) {
          fn(null, this.#samlOptions);
        }
      }
      new MultiSamlStrategy(new StrategyConfig(), noop, noop).authenticate(loginStart, {});

      const { options } = authenticateStub.firstCall.thisValue._saml;
      expect(options.issuer).to.equal("onesaml_login");
    });

    it("keeps the constructor's value where an inherited one is undefined", function () {
      class ProviderWithoutIdpIssuer extends Provider {
        get idpIssuer() {
          return undefined;
        }
      }
      createStrategy(new ProviderWithoutIdpIssuer(), {
        idpIssuer: "https://shared.example.com",
      }).authenticate(loginStart, {});

      const { options } = authenticateStub.firstCall.thisValue._saml;
      expect(options.idpIssuer).to.equal("https://shared.example.com");
    });

    it("reports an inherited setting that needs a shared cacheProvider", function () {
      class ReplayRejectingProvider extends Provider {
        get rejectReplayedAssertions() {
          return true;
        }
      }
      const strategy = createStrategy(new ReplayRejectingProvider());
      const errorStub = sinon.stub(strategy, "error");
      strategy.authenticate(loginStart, {});

      sinon.assert.calledOnce(errorStub);
      expect(errorStub.firstCall.args[0].message).to.contain("for rejectReplayedAssertions: true");
      sinon.assert.notCalled(authenticateStub);
    });

    it("passes an error thrown by a getter to error()", function () {
      class FailingProvider extends Provider {
        get idpIssuer(): string {
          throw new Error("My getter error");
        }
      }
      const strategy = createStrategy(new FailingProvider());
      const errorStub = sinon.stub(strategy, "error");
      strategy.authenticate(loginStart, {});

      sinon.assert.calledOnce(errorStub);
      expect(errorStub.firstCall.args[0].message).to.equal("My getter error");
      sinon.assert.notCalled(authenticateStub);
    });
  });

  describe("shared cacheProvider", function () {
    const samlOptions = {
      idpCert: FAKE_CERT,
      issuer: "onesaml_login",
      callbackUrl: "https://www.example.com",
    };
    const loginStart = { query: {}, body: {} } as unknown as RequestWithUser;
    const postedResponse = {
      query: {},
      body: { SAMLResponse: "response" },
    } as unknown as RequestWithUser;
    const postedRequest = {
      query: {},
      body: { SAMLRequest: "request" },
    } as unknown as RequestWithUser;
    // A GET, which an application may route without parsing a body.
    const redirectedResponse = {
      query: { SAMLResponse: "response" },
    } as unknown as RequestWithUser;
    let superAuthenticateStub: sinon.SinonStub;

    beforeEach(function () {
      superAuthenticateStub = sinon.stub(AbstractStrategy.prototype, "authenticate");
    });

    afterEach(function () {
      superAuthenticateStub.restore();
    });

    function createStrategy(
      constructorOptions: Partial<PassportSamlConfig>,
      providerOptions: Partial<PassportSamlConfig>,
    ) {
      const strategy = new MultiSamlStrategy(
        {
          ...constructorOptions,
          getSamlOptions: (req: express.Request, fn: StrategyOptionsCallback) =>
            fn(null, { ...samlOptions, ...providerOptions }),
        },
        noop,
        noop,
      );
      const errorStub = sinon.stub(strategy, "error");
      return { strategy, errorStub };
    }

    it('reports an error instead of starting a login under validateInResponseTo: "always" without one', function () {
      const { strategy, errorStub } = createStrategy(
        {},
        { validateInResponseTo: ValidateInResponseTo.always },
      );

      strategy.authenticate(loginStart, {});

      sinon.assert.calledOnce(errorStub);
      expect(errorStub.firstCall.args[0].message)
        .to.contain('for validateInResponseTo: "always"')
        .and.to.contain("InMemoryCacheProvider");
      sinon.assert.notCalled(superAuthenticateStub);
    });

    it('starts a login under validateInResponseTo: "always" with one from getSamlOptions', function () {
      const { strategy, errorStub } = createStrategy(
        {},
        {
          validateInResponseTo: ValidateInResponseTo.always,
          cacheProvider: new InMemoryCacheProvider(),
        },
      );

      strategy.authenticate(loginStart, {});

      sinon.assert.notCalled(errorStub);
      sinon.assert.calledOnce(superAuthenticateStub);
    });

    it('starts a login under validateInResponseTo: "always" with one passed to the constructor', function () {
      const { strategy, errorStub } = createStrategy(
        { cacheProvider: new InMemoryCacheProvider() },
        { validateInResponseTo: ValidateInResponseTo.always },
      );

      strategy.authenticate(loginStart, {});

      sinon.assert.notCalled(errorStub);
      sinon.assert.calledOnce(superAuthenticateStub);
    });

    it('leaves incoming messages and logout starts alone under validateInResponseTo: "always"', function () {
      const { strategy, errorStub } = createStrategy(
        {},
        { validateInResponseTo: ValidateInResponseTo.always },
      );

      strategy.authenticate(postedResponse, {});
      strategy.authenticate(postedRequest, {});
      strategy.authenticate(redirectedResponse, {});
      strategy.authenticate(loginStart, { samlFallback: "logout-request" });

      sinon.assert.notCalled(errorStub);
      sinon.assert.callCount(superAuthenticateStub, 4);
    });

    it('starts a login under validateInResponseTo: "ifPresent" without one', function () {
      const { strategy, errorStub } = createStrategy(
        {},
        { validateInResponseTo: ValidateInResponseTo.ifPresent },
      );

      strategy.authenticate(loginStart, {});

      sinon.assert.notCalled(errorStub);
      sinon.assert.calledOnce(superAuthenticateStub);
    });

    it("reports an error for a login start or a posted SAMLResponse under rejectReplayedAssertions without one", function () {
      const { strategy, errorStub } = createStrategy({}, { rejectReplayedAssertions: true });

      strategy.authenticate(loginStart, {});
      strategy.authenticate(postedResponse, {});

      sinon.assert.calledTwice(errorStub);
      expect(errorStub.firstCall.args[0].message).to.contain("for rejectReplayedAssertions: true");
      expect(errorStub.secondCall.args[0].message).to.contain("for rejectReplayedAssertions: true");
      sinon.assert.notCalled(superAuthenticateStub);
    });

    it("leaves logout messages and logout starts alone under rejectReplayedAssertions without one", function () {
      const { strategy, errorStub } = createStrategy({}, { rejectReplayedAssertions: true });

      strategy.authenticate(postedRequest, {});
      strategy.authenticate(redirectedResponse, {});
      strategy.authenticate(loginStart, { samlFallback: "logout-request" });

      sinon.assert.notCalled(errorStub);
      sinon.assert.calledThrice(superAuthenticateStub);
    });

    it("accepts a posted SAMLResponse under rejectReplayedAssertions with one", function () {
      const { strategy, errorStub } = createStrategy(
        {},
        { rejectReplayedAssertions: true, cacheProvider: new InMemoryCacheProvider() },
      );

      strategy.authenticate(postedResponse, {});

      sinon.assert.notCalled(errorStub);
      sinon.assert.calledOnce(superAuthenticateStub);
    });
  });
});
