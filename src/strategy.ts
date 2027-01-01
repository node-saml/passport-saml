import { Strategy as PassportStrategy } from "passport-strategy";
import { strict as assert } from "assert";
import * as querystring from "querystring";
import { Profile, SAML } from "@node-saml/node-saml";
import { PassportSamlConstructorConfig } from "./types";
import {
  AuthenticateOptions,
  RequestWithUser,
  User,
  VerifiedCallback,
  VerifyWithoutRequest,
  VerifyWithRequest,
} from "./types";
import { Request } from "express";

export abstract class AbstractStrategy extends PassportStrategy {
  static readonly newSamlProviderOnConstruct: boolean;

  name: string;
  _signonVerify: VerifyWithRequest | VerifyWithoutRequest;
  _logoutVerify: VerifyWithRequest | VerifyWithoutRequest;
  _saml: SAML | undefined;
  _passReqToCallback?: boolean;

  constructor(
    options: PassportSamlConstructorConfig,
    signonVerify: VerifyWithRequest,
    logoutVerify: VerifyWithRequest,
  );
  constructor(
    options: PassportSamlConstructorConfig,
    signonVerify: VerifyWithoutRequest,
    logoutVerify: VerifyWithoutRequest,
  );
  constructor(options: PassportSamlConstructorConfig, signonVerify: never, logoutVerify: never) {
    super();
    if (typeof options === "function") {
      throw new Error("Mandatory SAML options missing");
    }

    if (!signonVerify || typeof signonVerify != "function") {
      throw new Error("SAML authentication strategy requires a verify function");
    }

    // Customizing the name can be useful to support multiple SAML configurations at the same time.
    // Unlike other options, this one gets deleted instead of passed along.
    if (options.name) {
      this.name = options.name;
    } else {
      this.name = "saml";
    }

    this._signonVerify = signonVerify;
    this._logoutVerify = logoutVerify;
    if ((this.constructor as typeof Strategy).newSamlProviderOnConstruct) {
      this._saml = new SAML(options);
    }
    this._passReqToCallback = !!options.passReqToCallback;
  }

  authenticate(req: Request, options: AuthenticateOptions): void {
    if (this._saml == null) {
      throw new Error("Can't get authenticate without a SAML provider defined.");
    }

    options.samlFallback = options.samlFallback || "login-request";
    const validateCallback = async ({
      profile,
      loggedOut,
      relayState,
    }: {
      profile: Profile | null;
      loggedOut: boolean;
      relayState?: string;
    }) => {
      if (loggedOut) {
        if (profile != null) {
          // When logging out a user, use the consumer's `validate` function to check that
          // the `profile` associated with the logout request resolves to the same user
          // as the `profile` associated with the current session.
          const verified = async (logoutUser?: User) => {
            let userMatch = true;
            try {
              // Check to see if we are logging out the user that is currently logged in to craft a proper IdP response
              // It is up to the caller to return the same `User` as we have currently recorded as logged in for a successful logout

              assert.deepStrictEqual(req.user, logoutUser);
            } catch {
              userMatch = false;
            }

            // Also if the users do not match, because the same user can fail that comparison, such as after a
            // change to the account.
            await new Promise((resolve, reject) => {
              const ended: unknown = req.logout((err) => {
                if (err) {
                  return reject(err);
                }
                resolve(undefined);
              });
              // `@fastify/passport` returns a promise and never calls the callback.
              if (req.logout.length === 0 && ended instanceof Promise) {
                resolve(ended);
              }
            });

            if (this._saml == null) {
              return this.error(
                new Error("Can't get logout response URL without a SAML provider defined."),
              );
            } else {
              this._saml.getLogoutResponseUrl(
                profile,
                relayState ?? "",
                options,
                userMatch,
                redirectIfSuccess,
              );
            }
          };

          let logoutUser: User | undefined;
          try {
            logoutUser = await new Promise((resolve, reject) => {
              const verifedCallback: VerifiedCallback = (err: Error | null, logoutUser?: User) => {
                if (err) {
                  return reject(err);
                }
                resolve(logoutUser);
              };

              if (this._passReqToCallback) {
                (this._logoutVerify as VerifyWithRequest)(req, profile, verifedCallback);
              } else {
                (this._logoutVerify as VerifyWithoutRequest)(profile, verifedCallback);
              }
            });
          } catch (err) {
            return this.error(err as Error);
          }
          await verified(logoutUser);
        } else {
          // If the `profile` object was null, this is just a logout acknowledgment, so we take no action
          return this.pass();
        }
      } else {
        const verified = (err: Error | null, user?: User, info?: unknown) => {
          if (err) {
            return this.error(err);
          }

          if (!user) {
            return this.fail(info, 401);
          }

          this.success(user, info);
        };

        if (this._passReqToCallback) {
          (this._signonVerify as VerifyWithRequest)(req, profile, verified);
        } else {
          (this._signonVerify as VerifyWithoutRequest)(profile, verified);
        }
      }
    };

    const redirectIfSuccess = (err: Error | null, url?: string) => {
      if (err) {
        this.error(err);
      } else if (url == null) {
        this.error(new Error("Invalid logout redirect URL."));
      } else {
        this.redirect(url);
      }
    };

    // A repeated parameter is an array, which `concat` flattens.
    const messages = ([] as unknown[])
      .concat(
        req.query?.SAMLRequest,
        req.query?.SAMLResponse,
        req.body?.SAMLRequest,
        req.body?.SAMLResponse,
      )
      .filter(Boolean);
    if (messages.length > 1) {
      return this.error(new Error("The request has more than one SAML message"));
    }

    if (req.query?.SAMLResponse || req.query?.SAMLRequest) {
      // Sliced, not parsed: a URL parser can re-encode the bytes the signature covers.
      const queryStart = req.url.indexOf("?");
      const originalQuery = queryStart === -1 ? "" : req.url.slice(queryStart + 1);
      const received = querystring.parse(originalQuery, "&", "=", { maxKeys: 0 });
      // The default parser of Express 4 reads `[RelayState]` as `RelayState`, which no signature
      // covers. Check this before validation, which uses up the ID of the logout request that a
      // response answers.
      for (const name of ["RelayState", "Signature"]) {
        if (req.query[name] != null && req.query[name] !== received[name]) {
          return this.error(
            new Error(`The parsed query has a ${name} that the query string does not`),
          );
        }
      }
      // 6.0.0 rejects an unsigned message. Until then, accept one unless the application chose.
      this._saml.options.allowUnsignedRedirectLogout ??= true;
      this._saml
        .validateRedirectAsync(originalQuery)
        .then(validateCallback)
        .catch((err) => this.error(err));
    } else if (req.body?.SAMLResponse) {
      this._saml
        .validatePostResponseAsync(req.body)
        .then(validateCallback)
        .catch((err) => this.error(err));
    } else if (req.body?.SAMLRequest) {
      this._saml
        .validatePostRequestAsync(req.body)
        // Read before a verify function that is given `req` can change it.
        // SAML 2.0 Bindings, section 3.5.3
        // https://docs.oasis-open.org/security/saml/v2.0/saml-bindings-2.0-os.pdf
        .then((result) => validateCallback({ ...result, relayState: req.body.RelayState }))
        .catch((err) => this.error(err));
    } else {
      const requestHandler = {
        "login-request": async () => {
          try {
            if (this._saml == null) {
              throw new Error("Can't process login request without a SAML provider defined.");
            }

            const RelayState =
              (req.query && req.query.RelayState) || (req.body && req.body.RelayState);
            if (this._saml.options.authnRequestBinding === "HTTP-POST") {
              const data = await this._saml.getAuthorizeFormAsync(RelayState, options);
              const res = req.res;
              res?.send(data);
            } else {
              // Defaults to HTTP-Redirect
              this.redirect(await this._saml.getAuthorizeUrlAsync(RelayState, options));
            }
          } catch (err) {
            this.error(err as Error);
          }
        },
        "logout-request": async () => {
          if (this._saml == null) {
            throw new Error("Can't process logout request without a SAML provider defined.");
          }

          try {
            const RelayState =
              (req.query && req.query.RelayState) || (req.body && req.body.RelayState);
            // Defaults to HTTP-Redirect
            this.redirect(
              await this._saml.getLogoutUrlAsync(req.user as Profile, RelayState, options),
            );
          } catch (err) {
            this.error(err as Error);
          }
        },
      }[options.samlFallback];

      requestHandler();
    }
  }

  logout(req: RequestWithUser, callback: (err: Error | null, url?: string | null) => void): void {
    if (this._saml == null) {
      throw new Error("Can't logout without a SAML provider defined.");
    }
    const RelayState = (req.query && req.query.RelayState) || (req.body && req.body.RelayState);
    this._saml
      .getLogoutUrlAsync(req.user as Profile, RelayState, {})
      .then((url) => callback(null, url))
      .catch((err) => callback(err));
  }

  protected _generateServiceProviderMetadata(
    decryptionCert: string | null,
    signingCert?: string | string[] | null,
  ): string {
    if (this._saml == null) {
      throw new Error("Can't generate service provider metadata without a SAML provider defined.");
    }

    return this._saml.generateServiceProviderMetadata(decryptionCert, signingCert);
  }

  // This is redundant, but helps with testing
  error(err: Error): void {
    super.error(err);
  }
  redirect(url: string, status?: number): void {
    super.redirect(url, status);
  }
  success(user: unknown, info?: unknown): void {
    super.success(user, info);
  }
}

export class Strategy extends AbstractStrategy {
  static readonly newSamlProviderOnConstruct = true;

  generateServiceProviderMetadata(
    decryptionCert: string | null,
    signingCert?: string | string[] | null,
  ): string {
    return this._generateServiceProviderMetadata(decryptionCert, signingCert);
  }
}
