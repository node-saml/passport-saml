# Changelog

## 5.2.0 (2027-01-01)

#### 🚀 Minor Changes

- Send additionalParams in the HTTP-POST login form [#1003](https://github.com/node-saml/passport-saml/pull/1003)
- [**security**] Validate Redirect logouts from the query string alone, and accept `idpIssuer: false` [#1017](https://github.com/node-saml/passport-saml/pull/1017)

#### 🔗 Dependencies

- Update devDependencies to new majors that pass CI on Node 18 [#1006](https://github.com/node-saml/passport-saml/pull/1006)
- Update dependencies within their current major versions [#1001](https://github.com/node-saml/passport-saml/pull/1001)

#### 🐛 Bug Fixes

- Reject a request that has more than one SAML message [#1025](https://github.com/node-saml/passport-saml/pull/1025)
- End the session before answering a logout request from the IdP [#1022](https://github.com/node-saml/passport-saml/pull/1022)
- Keep options that a MultiSamlStrategy config inherits from its class [#1015](https://github.com/node-saml/passport-saml/pull/1015)
- Stop calling deprecated Node and node-saml APIs [#1009](https://github.com/node-saml/passport-saml/pull/1009)
- Fail fast when MultiSamlStrategy needs a shared cacheProvider [#1000](https://github.com/node-saml/passport-saml/pull/1000)
- Report MultiSamlStrategy configuration errors instead of crashing [#1002](https://github.com/node-saml/passport-saml/pull/1002)
- [**security**] Take a Redirect-binding logout's RelayState from the query string only [#1005](https://github.com/node-saml/passport-saml/pull/1005)

#### 📚 Documentation

- Rewrite the README in simpler English, and explain logout [#1023](https://github.com/node-saml/passport-saml/pull/1023)
- Add a security policy [#1011](https://github.com/node-saml/passport-saml/pull/1011)
- Add AGENTS.md and CLAUDE.md [#1007](https://github.com/node-saml/passport-saml/pull/1007)

#### 🧪 Tests

- Test the errors that Strategy reports and the parameters it sends with logouts [#1021](https://github.com/node-saml/passport-saml/pull/1021)

#### ⚙️ Technical Tasks

- Add deprecations, tests, and changes without a pull request to the changelog [#997](https://github.com/node-saml/passport-saml/pull/997)
- Make the pull request and issue templates short and specific [#1018](https://github.com/node-saml/passport-saml/pull/1018)

---

## v5.1.1 (2026-09-28)

#### 🔗 Dependencies

- Update CI actions and test on current Node LTS versions [#989](https://github.com/node-saml/passport-saml/pull/989)
- Update dependencies within their current majors [#987](https://github.com/node-saml/passport-saml/pull/987)
- Bump actions/checkout from 3 to 4 [#903](https://github.com/node-saml/passport-saml/pull/903)

#### 📚 Documentation

- Modernize and correct the README examples [#992](https://github.com/node-saml/passport-saml/pull/992)
- Update README sponsors and badges [#990](https://github.com/node-saml/passport-saml/pull/990)
- Document how RelayState flows through login and logout [#986](https://github.com/node-saml/passport-saml/pull/986)
- Update documentation for Express v5 [#967](https://github.com/node-saml/passport-saml/pull/967)

---

## v5.1.0 (2025-07-24)

#### 🔗 Dependencies

- Revert `release-it` for Node@18 compatibility [#962](https://github.com/node-saml/passport-saml/pull/962)
- Update minor dependencies [#961](https://github.com/node-saml/passport-saml/pull/961)

#### 📚 Documentation

- Update Sponsor information - Stytch [#960](https://github.com/node-saml/passport-saml/pull/960)

#### ⚙️ Technical Tasks

- Lint [#954](https://github.com/node-saml/passport-saml/pull/954)

---

## v5.0.1 (2025-03-14)

#### 🔗 Dependencies

- [**security**] Update node-saml/xml-crypto to address CVE [#953](https://github.com/node-saml/passport-saml/pull/953)
- Bump github/codeql-action from 2 to 3 [#902](https://github.com/node-saml/passport-saml/pull/902)

#### 📚 Documentation

- Update README.md to reflect updated node-saml [#945](https://github.com/node-saml/passport-saml/pull/945)

---

## v5.0.0 (2024-03-27)

#### 💣 Major Changes

- Update major versions of dependencies [#896](https://github.com/node-saml/passport-saml/pull/896)
- Update to @node-saml/node-saml v5 [#894](https://github.com/node-saml/passport-saml/pull/894)
- Update to Node 18 [#893](https://github.com/node-saml/passport-saml/pull/893)
- Clean up types [#813](https://github.com/node-saml/passport-saml/pull/813)

#### 🔗 Dependencies

- Update nested dependencies [#898](https://github.com/node-saml/passport-saml/pull/898)
- Update prettier [#897](https://github.com/node-saml/passport-saml/pull/897)
- Update minor dependencies [#895](https://github.com/node-saml/passport-saml/pull/895)

#### 🐛 Bug Fixes

- Fix circular references #879 [#880](https://github.com/node-saml/passport-saml/pull/880)
- StrategyOptionsCallback shouldn't have to pass all SAML options [#838](https://github.com/node-saml/passport-saml/pull/838)

#### 📚 Documentation

- Fix README to require correct module name [#884](https://github.com/node-saml/passport-saml/pull/884)
- Update README to point to `node-saml` documentation [#886](https://github.com/node-saml/passport-saml/pull/886)
- Clarify SLO support in `passport-saml` [#862](https://github.com/node-saml/passport-saml/pull/862)

#### ⚙️ Technical Tasks

- Adjust type enforcement to remove warnings [#889](https://github.com/node-saml/passport-saml/pull/889)
- Update `package.json` script to mirror `node-saml` [#888](https://github.com/node-saml/passport-saml/pull/888)
- Remove unused `AuthorizeOptions` type [#887](https://github.com/node-saml/passport-saml/pull/887)
- Add bot to close stale issues [#864](https://github.com/node-saml/passport-saml/pull/864)
- Roll-up changelog entries for beta releases [#867](https://github.com/node-saml/passport-saml/pull/867)

---

## v4.0.4 (2023-05-30)

#### 🐛 Bug Fixes

- Revised AbstractStrategy for authenticate method to match PassportStrategy expectation [#861](https://github.com/node-saml/passport-saml/pull/861)

#### 📚 Documentation

- Update docs/adfs/README.md and move to wiki [#840](https://github.com/node-saml/passport-saml/pull/840)

---

## v4.0.3 (2023-04-11)

#### 🔗 Dependencies

- [**security**] Use secure version of node-saml [#855](https://github.com/node-saml/passport-saml/pull/855)

#### 📚 Documentation

- Fix minor typos [#853](https://github.com/node-saml/passport-saml/pull/853)

---

## v4.0.2 (2022-12-13)

#### 🔗 Dependencies

- Bump eslint from 8.26.0 to 8.29.0 [#827](https://github.com/node-saml/passport-saml/pull/827)
- Bump @typescript-eslint/parser from 5.41.0 to 5.46.1 [#826](https://github.com/node-saml/passport-saml/pull/826)
- Bump @xmldom/xmldom from 0.8.3 to 0.8.6 [#825](https://github.com/node-saml/passport-saml/pull/825)
- Bump prettier from 2.7.1 to 2.8.0 [#821](https://github.com/node-saml/passport-saml/pull/821)
- Bump @types/node from 14.18.33 to 14.18.34 [#819](https://github.com/node-saml/passport-saml/pull/819)
- Bump @typescript-eslint/eslint-plugin from 5.41.0 to 5.45.0 [#818](https://github.com/node-saml/passport-saml/pull/818)

#### 📚 Documentation

- Reference `node-saml` documentation from README [#815](https://github.com/node-saml/passport-saml/pull/815)
- Update README formatting and to provide clearer explanation of examples [#812](https://github.com/node-saml/passport-saml/pull/812)
- Update README.md [#810](https://github.com/node-saml/passport-saml/pull/810)

---

## v4.0.1 (2022-10-28)

#### ⚙️ Technical Tasks

- Update changelog [#797](https://github.com/node-saml/passport-saml/pull/797)

---

## v4.0.0 (2022-10-28)

#### 💣 Major Changes

- deps: use node-saml v4. See node-saml changelog for breaking changes: https://github.com/node-saml/node-saml/blob/master/CHANGELOG.md#v400-2022-10-28 [#796](https://github.com/node-saml/passport-saml/pull/796)
- Update node-saml to beta 5 -- See node-saml changelog for breaking changes [#783](https://github.com/node-saml/passport-saml/pull/783)
- Update node-saml dependency [#770](https://github.com/node-saml/passport-saml/pull/770)
- Update to support node-saml@4.0.0-beta.3 [#707](https://github.com/node-saml/passport-saml/pull/707)
- Update passport to 0.6.x -- See passport changelog for breaking changes [#698](https://github.com/node-saml/passport-saml/pull/698)
- Update packages; set minimum Node to 14 [#685](https://github.com/node-saml/passport-saml/pull/685)
- [**security**] Check user matches logout request before reporting logout success [#619](https://github.com/node-saml/passport-saml/pull/619)
- Remove `node-saml` code and use an import instead [#612](https://github.com/node-saml/passport-saml/pull/612)

#### 🚀 Minor Changes

- add MultiStrategyConfig type export [#675](https://github.com/node-saml/passport-saml/pull/675)
- Add support for multiple signing certs in metadata [#655](https://github.com/node-saml/passport-saml/pull/655)

#### 🔗 Dependencies

- Bump @xmldom/xmldom from 0.7.5 to 0.7.6 [#794](https://github.com/node-saml/passport-saml/pull/794)
- Bump @types/mocha from 9.1.1 to 10.0.0 [#781](https://github.com/node-saml/passport-saml/pull/781)
- Bump @types/express from 4.17.13 to 4.17.14 [#785](https://github.com/node-saml/passport-saml/pull/785)
- Bump @types/chai from 4.3.1 to 4.3.3 [#787](https://github.com/node-saml/passport-saml/pull/787)
- Bump @typescript-eslint/parser from 5.36.2 to 5.40.0 [#786](https://github.com/node-saml/passport-saml/pull/786)
- Bump eslint from 8.23.0 to 8.25.0 [#784](https://github.com/node-saml/passport-saml/pull/784)
- Bump codecov/codecov-action from 3.1.0 to 3.1.1 [#782](https://github.com/node-saml/passport-saml/pull/782)
- Bump @types/passport from 1.0.10 to 1.0.11 [#778](https://github.com/node-saml/passport-saml/pull/778)
- Bump vm2 from 3.9.9 to 3.9.11 [#777](https://github.com/node-saml/passport-saml/pull/777)
- Bump concurrently from 7.3.0 to 7.4.0 [#773](https://github.com/node-saml/passport-saml/pull/773)
- Bump @types/node from 14.18.22 to 14.18.28 [#772](https://github.com/node-saml/passport-saml/pull/772)
- Bump @types/passport from 1.0.9 to 1.0.10 [#771](https://github.com/node-saml/passport-saml/pull/771)
- Bump @typescript-eslint/eslint-plugin from 5.30.7 to 5.36.2 [#766](https://github.com/node-saml/passport-saml/pull/766)
- Bump eslint from 8.20.0 to 8.23.0 [#759](https://github.com/node-saml/passport-saml/pull/759)
- Bump @typescript-eslint/parser from 5.30.7 to 5.36.2 [#767](https://github.com/node-saml/passport-saml/pull/767)
- Bump concurrently from 7.2.2 to 7.3.0 [#741](https://github.com/node-saml/passport-saml/pull/741)
- Bump @types/node from 14.18.21 to 14.18.22 [#740](https://github.com/node-saml/passport-saml/pull/740)
- Bump @typescript-eslint/parser from 5.30.5 to 5.30.7 [#737](https://github.com/node-saml/passport-saml/pull/737)
- Bump eslint from 8.19.0 to 8.20.0 [#736](https://github.com/node-saml/passport-saml/pull/736)
- Bump @types/sinon from 10.0.12 to 10.0.13 [#738](https://github.com/node-saml/passport-saml/pull/738)
- Bump ts-node from 10.8.2 to 10.9.1 [#732](https://github.com/node-saml/passport-saml/pull/732)
- Bump @typescript-eslint/eslint-plugin from 5.30.5 to 5.30.7 [#739](https://github.com/node-saml/passport-saml/pull/739)
- Bump parse-url from 6.0.0 to 6.0.2 [#730](https://github.com/node-saml/passport-saml/pull/730)
- Bump @typescript-eslint/parser from 5.30.3 to 5.30.5 [#726](https://github.com/node-saml/passport-saml/pull/726)
- Bump eslint-plugin-prettier from 4.0.0 to 4.2.1 [#722](https://github.com/node-saml/passport-saml/pull/722)
- Bump eslint from 8.18.0 to 8.19.0 [#719](https://github.com/node-saml/passport-saml/pull/719)
- Bump @typescript-eslint/eslint-plugin from 5.30.3 to 5.30.5 [#725](https://github.com/node-saml/passport-saml/pull/725)
- Bump ts-node from 10.8.0 to 10.8.2 [#723](https://github.com/node-saml/passport-saml/pull/723)
- Bump @typescript-eslint/eslint-plugin from 5.29.0 to 5.30.3 [#716](https://github.com/node-saml/passport-saml/pull/716)
- Bump @types/sinon from 10.0.11 to 10.0.12 [#717](https://github.com/node-saml/passport-saml/pull/717)
- Bump @typescript-eslint/parser from 5.29.0 to 5.30.3 [#718](https://github.com/node-saml/passport-saml/pull/718)
- Bump actions/checkout from 2 to 3 [#713](https://github.com/node-saml/passport-saml/pull/713)
- Bump github/codeql-action from 1 to 2 [#712](https://github.com/node-saml/passport-saml/pull/712)
- Update dependencies [#696](https://github.com/node-saml/passport-saml/pull/696)
- Bump follow-redirects from 1.14.4 to 1.15.1 [#695](https://github.com/node-saml/passport-saml/pull/695)
- Bump npm from 8.6.0 to 8.12.0 [#694](https://github.com/node-saml/passport-saml/pull/694)
- [**security**] Bump ansi-regex from 4.1.0 to 4.1.1 [#688](https://github.com/node-saml/passport-saml/pull/688)
- Move TypeScript-required types to dependencies from devDependencies [#686](https://github.com/node-saml/passport-saml/pull/686)
- Update packages [#641](https://github.com/node-saml/passport-saml/pull/641)

#### 📚 Documentation

- Update badges for scoped package [#710](https://github.com/node-saml/passport-saml/pull/710)
- Update badges for scoped package [#709](https://github.com/node-saml/passport-saml/pull/709)
- docs: move history note to the bottom and expand it. [#708](https://github.com/node-saml/passport-saml/pull/708)
- Update README to remove an insecure suggestion [#704](https://github.com/node-saml/passport-saml/pull/704)
- Document passive option [#660](https://github.com/node-saml/passport-saml/pull/660)
- Read me update for authnContext example for ADFS [#647](https://github.com/node-saml/passport-saml/pull/647)

#### ⚙️ Technical Tasks

- Clean working folder before doing a release build [#793](https://github.com/node-saml/passport-saml/pull/793)
- Update changelog build tools [#792](https://github.com/node-saml/passport-saml/pull/792)
- Add prerelease script [#775](https://github.com/node-saml/passport-saml/pull/775)
- Update changelog and changelog building tools [#774](https://github.com/node-saml/passport-saml/pull/774)
- Reduce dependabot update frequency [#765](https://github.com/node-saml/passport-saml/pull/765)
- Have dependabot update package.json too [#764](https://github.com/node-saml/passport-saml/pull/764)
- Have dependabot update package.json too [#724](https://github.com/node-saml/passport-saml/pull/724)
- Add dependabot config file [#711](https://github.com/node-saml/passport-saml/pull/711)
- Move to NPM organization [#705](https://github.com/node-saml/passport-saml/pull/705)
- Add code coverage workflow [#706](https://github.com/node-saml/passport-saml/pull/706)
- Replace integration tests with unit tests [#702](https://github.com/node-saml/passport-saml/pull/702)
- Add code coverage [#701](https://github.com/node-saml/passport-saml/pull/701)
- Adjust .mochars.json [#699](https://github.com/node-saml/passport-saml/pull/699)
- Migrate from "should" to "chai" [#687](https://github.com/node-saml/passport-saml/pull/687)
- Code cleanup in preparation for logout validation [#658](https://github.com/node-saml/passport-saml/pull/658)
- Update issue templates [#652](https://github.com/node-saml/passport-saml/pull/652)
- Fix main path in package.json [#623](https://github.com/node-saml/passport-saml/pull/623)

---

## v3.2.4 (2022-10-22)

#### 🔗 Dependencies

- Update @xlmdom/xmldom to v0.7.6 [#795](https://github.com/node-saml/passport-saml/pull/795)

---

## v3.2.3 (2022-10-13)

#### ⚙️ Technical Tasks

- Update changelog and related tools [#791](https://github.com/node-saml/passport-saml/pull/791)

---

## v3.2.2 (2022-10-11)

#### 🐛 Bug Fixes

- [**security**] Refuse the signature of a response that has more than one root element (CVE-2022-39299) [GHSA-m974-647v-whv7](https://github.com/node-saml/passport-saml/security/advisories/GHSA-m974-647v-whv7)

---

## v3.2.1 (2022-01-21)

#### 🔗 Dependencies

- Update xml-encryption to get rid of vulnerable node-forge [#667](https://github.com/node-saml/passport-saml/pull/667)

#### ⚙️ Technical Tasks

- Simplify typings [#657](https://github.com/node-saml/passport-saml/pull/657)

---

## v3.2.0 (2021-09-25)

#### 🔗 Dependencies

- Update dependencies [#640](https://github.com/node-saml/passport-saml/pull/640)

---

## v3.1.2 (2021-08-26)

#### 🔗 Dependencies

- Update xmldom to 0.7.2 - branch 3.x [#633](https://github.com/node-saml/passport-saml/pull/633)

---

## v3.1.1 (2021-07-28)

#### 🐛 Bug Fixes

- Patch algorithm definitions [#625](https://github.com/node-saml/passport-saml/pull/625)

---

## v3.1.0 (2021-06-17)

#### 🐛 Bug Fixes

- [**security**] Limit transforms for signed nodes [#595](https://github.com/node-saml/passport-saml/pull/595)
- Fix: Conflicting profile properties between profile and attributes [#593](https://github.com/node-saml/passport-saml/pull/593)
- Fix validateInResponseTo null check [#596](https://github.com/node-saml/passport-saml/pull/596)

#### 📚 Documentation

- Fix typo OnBefore -> NotBefore [#611](https://github.com/node-saml/passport-saml/pull/611)
- Update README with new Cache Provider interface [#608](https://github.com/node-saml/passport-saml/pull/608)

#### ⚙️ Technical Tasks

- Rebuild changelog for 3.0.0 [#605](https://github.com/node-saml/passport-saml/pull/605)

---

## v3.0.0 (2021-05-14)

#### 💣 Major Changes

- Update all dependencies to latest [#590](https://github.com/node-saml/passport-saml/pull/590)
- Add Node 16 support; drop Node 10 [#589](https://github.com/node-saml/passport-saml/pull/589)
- Enforce more secure XML encryption [#584](https://github.com/node-saml/passport-saml/pull/584)
- Node saml separation [#574](https://github.com/node-saml/passport-saml/pull/574)
- Remove support for deprecated `privateCert` [#569](https://github.com/node-saml/passport-saml/pull/569)
- Require cert for every strategy [#548](https://github.com/node-saml/passport-saml/pull/548)

#### 🚀 Minor Changes

- Add optional setting to set a ceiling on how old a SAML response is allowed to be [#577](https://github.com/node-saml/passport-saml/pull/577)
- Add WantAssertionsSigned [#536](https://github.com/node-saml/passport-saml/pull/536)
- Allow for authnRequestBinding in SAML options [#529](https://github.com/node-saml/passport-saml/pull/529)

#### 🔗 Dependencies

- Update all packages to latest semver-minor [#588](https://github.com/node-saml/passport-saml/pull/588)
- Update xml-encryption to v1.2.3 [#567](https://github.com/node-saml/passport-saml/pull/567)
- Revert "Update xml-encryption to v1.2.3" [#564](https://github.com/node-saml/passport-saml/pull/564)
- Update xml-encryption to v1.2.3 [#560](https://github.com/node-saml/passport-saml/pull/560)
- Update xml-crypto to v2.1.1 [#558](https://github.com/node-saml/passport-saml/pull/558)
- bump xmldom to 0.5.x since all lower versions have security issue [#551](https://github.com/node-saml/passport-saml/pull/551)

#### 🐛 Bug Fixes

- Improve the typing of the Strategy class hierarchy. [#554](https://github.com/node-saml/passport-saml/pull/554)
- Resolve XML-encoded carriage returns during signature validation [#576](https://github.com/node-saml/passport-saml/pull/576)

#### 📚 Documentation

- Remove deprecated field `privateCert` from README, tests [#591](https://github.com/node-saml/passport-saml/pull/591)
- Add support for more tags in the changelog [#592](https://github.com/node-saml/passport-saml/pull/592)
- Changelog [#587](https://github.com/node-saml/passport-saml/pull/587)
- Create of Code of Conduct [#573](https://github.com/node-saml/passport-saml/pull/573)
- Update readme on using multiSamlStrategy [#531](https://github.com/node-saml/passport-saml/pull/531)

#### 🧪 Tests

- Fix incorrect import of compiled files in tests [#572](https://github.com/node-saml/passport-saml/pull/572)

#### ⚙️ Technical Tasks

- Move XML functions to utility module [#571](https://github.com/node-saml/passport-saml/pull/571)
- Make sure CI builds test latest versions of dependencies [#570](https://github.com/node-saml/passport-saml/pull/570)
- Fix lint npm script to match all files including in src/ [#555](https://github.com/node-saml/passport-saml/pull/555)
- remove old callback functions, tests use async/await [#545](https://github.com/node-saml/passport-saml/pull/545)
- Tests use typescript [#534](https://github.com/node-saml/passport-saml/pull/534)
- async / await in cache interface [#532](https://github.com/node-saml/passport-saml/pull/532)
- Format code and enforce code style on PR [#527](https://github.com/node-saml/passport-saml/pull/527)
- async/await for saml.ts [#496](https://github.com/node-saml/passport-saml/pull/496)

---

## v2.2.0 (2021-04-23)

#### ⚠️ Deprecations

- Add deprecation notices for renamed variables [#568](https://github.com/node-saml/passport-saml/pull/568)

#### 🐛 Bug Fixes

- Resolve XML-encoded carriage returns during signature validation (2.x) [#578](https://github.com/node-saml/passport-saml/pull/578)

---

## v2.1.0 (2021-03-19)

#### 🔗 Dependencies

- Update xml-encryption to v1.2.3 (branch 2.x) [#566](https://github.com/node-saml/passport-saml/pull/566)
- Revert "Update xml-encryption to v1.2.3" [#565](https://github.com/node-saml/passport-saml/pull/565)
- Update xml-encryption to v1.2.3 [#562](https://github.com/node-saml/passport-saml/pull/562)
- Update xml-crypto to v2.1.1 [#557](https://github.com/node-saml/passport-saml/pull/557)

---

## v2.0.6 (2021-03-15)

#### 🔗 Dependencies

- bump xmldom to 0.5.x since all lower versions have security issue (#551) [#553](https://github.com/node-saml/passport-saml/pull/553)

---

## v2.0.5 (2021-01-29)

#### ⚙️ Technical Tasks

- Ignore `test` folder when building npm package [#526](https://github.com/node-saml/passport-saml/pull/526)

---

## v2.0.4 (2021-01-19)

#### ⚙️ Technical Tasks

- Generating changelog using gren [#518](https://github.com/node-saml/passport-saml/pull/518)

---

## v2.0.3 (2020-12-21)

#### 🚀 Minor Changes

- dev: add @types/xml-encryption [#517](https://github.com/node-saml/passport-saml/pull/517)

#### 🔗 Dependencies

- upgrade deps to latest versions [#514](https://github.com/node-saml/passport-saml/pull/514)
- Bump ini from 1.3.5 to 1.3.8 [#513](https://github.com/node-saml/passport-saml/pull/513)

#### 🐛 Bug Fixes

- Reexport SamlConfig type to solve a regression in consumer packages [#516](https://github.com/node-saml/passport-saml/pull/516)
- normalize signature line endings before loading signature block to xml-crypto [#512](https://github.com/node-saml/passport-saml/pull/512)
- fix: derive SamlConfig from SAMLOptions [#515](https://github.com/node-saml/passport-saml/pull/515)
- fix(typing): Export Multi SAML types [#505](https://github.com/node-saml/passport-saml/pull/505)
- add ts-ignore to generated type definitions for multisaml strategy [#508](https://github.com/node-saml/passport-saml/pull/508)
- fix(typing): multi saml strategy export [#503](https://github.com/node-saml/passport-saml/pull/503)
- support windows line breaks in keys [#500](https://github.com/node-saml/passport-saml/pull/500)

#### 📚 Documentation

- docs(scoping): fix for example [#504](https://github.com/node-saml/passport-saml/pull/504)
- minor - fix typo in README [#506](https://github.com/node-saml/passport-saml/pull/506)

#### ⚙️ Technical Tasks

- Prettier + ESLint + onchange = Happiness [#493](https://github.com/node-saml/passport-saml/pull/493)

---

## v2.0.2 (2020-11-05)

#### 🐛 Bug Fixes

- normalize line endings before signature validation [#498](https://github.com/node-saml/passport-saml/pull/498)

---

## v2.0.1 (2020-11-03)

#### 🐛 Bug Fixes

- Add deprecation notice for privateCert; fix bug [#492](https://github.com/node-saml/passport-saml/pull/492)

---

## v2.0.0 (2020-11-03)

#### 💣 Major Changes

- Always throw error objects instead of strings [#412](https://github.com/node-saml/passport-saml/pull/412)

#### 🚀 Minor Changes

- Allow for use of privateKey instead of privateCert [#488](https://github.com/node-saml/passport-saml/pull/488)
- feat(authorize-request): idp scoping provider [#428](https://github.com/node-saml/passport-saml/pull/428)

#### 🔗 Dependencies

- update version of xml2js to 0.4.23, fixes #479 [#486](https://github.com/node-saml/passport-saml/pull/486)

#### 🐛 Bug Fixes

- fix: disable esmoduleInterop setting [#483](https://github.com/node-saml/passport-saml/pull/483)

#### ⚙️ Technical Tasks

- inlineSources option for better source maps [#487](https://github.com/node-saml/passport-saml/pull/487)

---

## v1.5.0 (2020-10-29)

#### 🚀 Minor Changes

- validateSignature: Support XML docs that contain multiple signed node… [#481](https://github.com/node-saml/passport-saml/pull/481)
- validateSignature: Support XML docs that contain multiple signed nodes [#455](https://github.com/node-saml/passport-saml/pull/455)

#### 🐛 Bug Fixes

- Revert "validateSignature: Support XML docs that contain multiple signed nodes" [#480](https://github.com/node-saml/passport-saml/pull/480)

#### ⚙️ Technical Tasks

- outdated Q library was removed [#478](https://github.com/node-saml/passport-saml/pull/478)

---

## v1.4.2 (2020-10-29)

#### ⚙️ Technical Tasks

- Primary files use typescript [#477](https://github.com/node-saml/passport-saml/pull/477)

---

## v1.4.1 (2020-10-29)

#### ⚙️ Technical Tasks

- compatibility with @types/passport-saml, fixes #475 [#476](https://github.com/node-saml/passport-saml/pull/476)

---

## v1.4.0 (2020-10-28)

#### 💣 Major Changes

- Drop support for Node 8 [#462](https://github.com/node-saml/passport-saml/pull/462)

#### 🚀 Minor Changes

- try to use curl when wget is not available [#468](https://github.com/node-saml/passport-saml/pull/468)

#### 🔗 Dependencies

- bumped xml-crypto from 1.5.3 to 2.0.0 [#470](https://github.com/node-saml/passport-saml/pull/470)
- Upgrade xml-crypto dependency [#465](https://github.com/node-saml/passport-saml/pull/465)

#### 🐛 Bug Fixes

- Only make an attribute an object if it has child elements [#464](https://github.com/node-saml/passport-saml/pull/464)
- fix: add catch block to NameID decryption [#461](https://github.com/node-saml/passport-saml/pull/461)

#### 📚 Documentation

- Add PR template [#473](https://github.com/node-saml/passport-saml/pull/473)
- Fix typo [#434](https://github.com/node-saml/passport-saml/pull/434)

#### ⚙️ Technical Tasks

- Ts secondary files [#474](https://github.com/node-saml/passport-saml/pull/474)
- support typescript compilation [#469](https://github.com/node-saml/passport-saml/pull/469)
- Add GitHub Actions as Continuos Integration provider [#463](https://github.com/node-saml/passport-saml/pull/463)

---

## v1.3.5 (2020-09-16)

#### 🚀 Minor Changes

- Return object for XML-valued AttributeValues [#447](https://github.com/node-saml/passport-saml/pull/447)

#### 🔗 Dependencies

- [**security**] Update xml-encryption because of a vulnerability in node-forge [b696e58](https://github.com/node-saml/passport-saml/commit/b696e5895b8a7aa530280671d40ad487201a0564)
- Bump lodash from 4.17.15 to 4.17.20 [#449](https://github.com/node-saml/passport-saml/pull/449)
- Bump acorn from 7.1.0 to 7.4.0 [#448](https://github.com/node-saml/passport-saml/pull/448)

#### 📚 Documentation

- Revert "doc: announce site move." [#446](https://github.com/node-saml/passport-saml/pull/446)

---

## v1.3.4 (2020-07-21)

#### 🐛 Bug Fixes

- Fix multi saml strategy race conditions [#426](https://github.com/node-saml/passport-saml/pull/426)

---

## v1.3.3 (2020-02-19)

#### 🚀 Minor Changes

- Singleline private keys [#423](https://github.com/node-saml/passport-saml/pull/423)

---

## v1.3.2 (2020-02-12)

#### 🐛 Bug Fixes

- Revert "convert privateCert to PEM for signing" [#421](https://github.com/node-saml/passport-saml/pull/421)

---

## v1.3.1 (2020-02-11)

#### 🔗 Dependencies

- Upgrade xml-encryption to 1.0.0 [#420](https://github.com/node-saml/passport-saml/pull/420)

---

## v1.3.0 (2020-01-28)

#### 💣 Major Changes

- Drop support for Node 6 [dd1699a](https://github.com/node-saml/passport-saml/commit/dd1699ac04ec3968f8a6c763138e6503e160eec4)

#### 🚀 Minor Changes

- convert privateCert to PEM for signing [#390](https://github.com/node-saml/passport-saml/pull/390)
- add support for encrypted nameIDs in SLO request handling [#408](https://github.com/node-saml/passport-saml/pull/408)
- Issue #206: Support signing AuthnRequests using the HTTP-POST Binding [#207](https://github.com/node-saml/passport-saml/pull/207)

#### 🔗 Dependencies

- Bring-up xml-crypto to 1.4.0 [#400](https://github.com/node-saml/passport-saml/pull/400)

#### 🐛 Bug Fixes

- Do not delete the `name` option that the application passes [21ff020](https://github.com/node-saml/passport-saml/commit/21ff020e694801a77d52cd53ad6077d59eb0792c)
- attributeConsumingServiceIndex can be zero [#414](https://github.com/node-saml/passport-saml/pull/414)
- fix #393 adding 'inResponseTo' in the profile [#404](https://github.com/node-saml/passport-saml/pull/404)
- Fix #355 missing parts: tests. [#402](https://github.com/node-saml/passport-saml/pull/402)
- [**security**] Require an exact match for the signature algorithm [403a189](https://github.com/node-saml/passport-saml/commit/403a18998c573b545a3baac4cb37d4bd5bb41111)
- Check a Redirect signature on the original query string [91bac34](https://github.com/node-saml/passport-saml/commit/91bac34977dec9a0ff3e9af3dda9dd2c8402b969)

#### 📚 Documentation

- added passReqToCallback to docs [#417](https://github.com/node-saml/passport-saml/pull/417)
- Fix an issue readme formatting [#416](https://github.com/node-saml/passport-saml/pull/416)

#### 🧪 Tests

- Add tests to check for correct logout [#418](https://github.com/node-saml/passport-saml/pull/418)

#### ⚙️ Technical Tasks

- Fix minimum version of Node.js in Travis [#399](https://github.com/node-saml/passport-saml/pull/399)
- Add .editorconfig as suggested in #373 [#398](https://github.com/node-saml/passport-saml/pull/398)

---

## v1.2.0 (2019-07-26)

#### 🐛 Bug Fixes

- NameIDFormat fix [#375](https://github.com/node-saml/passport-saml/pull/375)
- Remove InResponseTo value if response validation fails [#341](https://github.com/node-saml/passport-saml/pull/341)

---

## v1.1.0 (2019-05-10)

#### 🚀 Minor Changes

- feat: add RequestedAuthnContext Comparison Type parameter [#360](https://github.com/node-saml/passport-saml/pull/360)
- InResponseTo support for logout [#356](https://github.com/node-saml/passport-saml/pull/356)
- Create a way to get provider metadata when using the MultiSamlStrategy [#323](https://github.com/node-saml/passport-saml/pull/323)
- Support InResponseTo validations in MultiSaml [#350](https://github.com/node-saml/passport-saml/pull/350)
- Add SamlResponseXML method to profile object [#330](https://github.com/node-saml/passport-saml/pull/330)
- Add option to disable SAML spec AuthnRequest optional value Assertion… [#315](https://github.com/node-saml/passport-saml/pull/315)

#### 🔗 Dependencies

- update xml crypto to 1.1.4 [#352](https://github.com/node-saml/passport-saml/pull/352)
- Update Node version in package.json to >=6 [#340](https://github.com/node-saml/passport-saml/pull/340)
- Upgrade xml-crypto to 1.1.2 [#344](https://github.com/node-saml/passport-saml/pull/344)

#### 🐛 Bug Fixes

- Fix broken tests [#367](https://github.com/node-saml/passport-saml/pull/367)
- Set explicitChar: true to make XML parsing consistent. Fixes issue #283 and #187 [#361](https://github.com/node-saml/passport-saml/pull/361)
- Fix Node Buffer deprecation warning: update 'new Buffer' to 'Buffer.from()' [#342](https://github.com/node-saml/passport-saml/pull/342)

#### 📚 Documentation

- Update README.md [#363](https://github.com/node-saml/passport-saml/pull/363)
- Fix #128 documentation for body-parser dependency [#326](https://github.com/node-saml/passport-saml/pull/326)

#### 🧪 Tests

- Fix for failing test [#347](https://github.com/node-saml/passport-saml/pull/347)

---

## v1.0.0 (2018-12-02)

#### 💣 Major Changes

- Adds signing key in the metadata service provider generation. [#306](https://github.com/node-saml/passport-saml/pull/306)

#### 🚀 Minor Changes

- Validate issuer on logout requests/responses if configured [#314](https://github.com/node-saml/passport-saml/pull/314)
- Support redirect for Logout flows [#277](https://github.com/node-saml/passport-saml/pull/277)
- Extend and document the profile object [#301](https://github.com/node-saml/passport-saml/pull/301)
- Include support for run-time params to be included in the generated URLs [#136](https://github.com/node-saml/passport-saml/pull/136)
- support multiple authnContext [#298](https://github.com/node-saml/passport-saml/pull/298)
- Support dynamic SAML configuration lookup [#276](https://github.com/node-saml/passport-saml/pull/276)

#### 🔗 Dependencies

- Update xml-crypto to 1.0.2 [#321](https://github.com/node-saml/passport-saml/pull/321)

#### 🐛 Bug Fixes

- [**security**] Refuse an empty `cert`, which turned off the signature check [f6b1c88](https://github.com/node-saml/passport-saml/commit/f6b1c885c0717f1083c664345556b535f217c102)
- feat(logout): handle null and undefined on nameQualifier [#311](https://github.com/node-saml/passport-saml/pull/311)
- Handle case of missing InResponseTo when validation is on [#302](https://github.com/node-saml/passport-saml/pull/302)
- entryPoint is compulsory for signed requests [#299](https://github.com/node-saml/passport-saml/pull/299)

---

## v0.35.0 (2018-08-14)

_No changelog for this release._

---

## v0.34.0 (2018-08-14)

_No changelog for this release._

---

## v0.33.0 (2018-02-16)

#### 🚀 Minor Changes

- New Feature: allow customizing the name of the strategy. [#262](https://github.com/node-saml/passport-saml/pull/262)

---

## v0.32.1 (2018-01-03)

_No changelog for this release._

---

## v0.32.0 (2018-01-03)

#### 🚀 Minor Changes

- Audience validation [#253](https://github.com/node-saml/passport-saml/pull/253)

#### 📚 Documentation

- README: fix typo `s/ADSF/ADFS/` [#251](https://github.com/node-saml/passport-saml/pull/251)

---

## v0.31.0 (2017-11-01)

#### 🚀 Minor Changes

- Support multiple and dynamic signing certificates [#218](https://github.com/node-saml/passport-saml/pull/218)

#### 📚 Documentation

- Upd: Mention ADFS 2016 with NameIDFormatError. [#242](https://github.com/node-saml/passport-saml/pull/242)

---

## v0.30.0 (2017-10-12)

#### 🐛 Bug Fixes

- [**security**] Use crypto.randomBytes for ID generation [#235](https://github.com/node-saml/passport-saml/pull/235)
- Fix: "TypeError: Cannot read property 'documentElement' of null" [#239](https://github.com/node-saml/passport-saml/pull/239)

---

## v0.20.2 (2017-10-10)

_No changelog for this release._

---

## v0.20.1 (2017-10-10)

#### 🚀 Minor Changes

- Add support for ProviderName attribute [#216](https://github.com/node-saml/passport-saml/pull/216)

#### 🐛 Bug Fixes

- handle bad privateCert [#231](https://github.com/node-saml/passport-saml/pull/231)

---

## v0.20.0 (2017-10-09)

#### 📚 Documentation

- Add badges to readme [#202](https://github.com/node-saml/passport-saml/pull/202)
- Update README to clarify that saml.cert requires a PEM-encoded x509 c… [#133](https://github.com/node-saml/passport-saml/pull/133)

---

## v0.16.2 (2017-10-05)

_No changelog for this release._

---

## v0.16.1 (2017-10-05)

_No changelog for this release._

---

## v0.16.0 (2017-04-01)

#### 🚀 Minor Changes

- Add the ability to sign with SHA-512 [#173](https://github.com/node-saml/passport-saml/pull/173)
- Support detached encrypted key [#166](https://github.com/node-saml/passport-saml/pull/166)

#### 🔗 Dependencies

- Remove unused ejs package from devDeps [#195](https://github.com/node-saml/passport-saml/pull/195)

#### 📚 Documentation

- Fixes #170: Clarify that the certificate are looking for is: [#171](https://github.com/node-saml/passport-saml/pull/171)

---

## v0.15.0 (2015-12-30)

#### 🚀 Minor Changes

- Adds HTTP-POST binding support for the SAML <AuthnRequest> [#129](https://github.com/node-saml/passport-saml/pull/129)
- Add NameQualifier and SPNameQualifier to nameID [#124](https://github.com/node-saml/passport-saml/pull/124)

#### 🐛 Bug Fixes

- Fix Subject dereference bug [#131](https://github.com/node-saml/passport-saml/pull/131)
- Do not sign custom query string parameters [#123](https://github.com/node-saml/passport-saml/pull/123)

---

## v0.14.0 (2015-11-02)

#### 🚀 Minor Changes

- Specify SingleLogoutService callback url [#122](https://github.com/node-saml/passport-saml/pull/122)

#### 📚 Documentation

- Document the skipRequestCompression [#121](https://github.com/node-saml/passport-saml/pull/121)

---

## v0.13.0 (2015-10-09)

#### 🔗 Dependencies

- xml-crypto: update to 0.8 [#116](https://github.com/node-saml/passport-saml/pull/116)

#### 🐛 Bug Fixes

- Ignore attribute with no attributeValue child [#111](https://github.com/node-saml/passport-saml/pull/111)
- Process all attribute statements instead of only first [#113](https://github.com/node-saml/passport-saml/pull/113)

#### ⚙️ Technical Tasks

- travis: remove node-0.8 and add node-4.0 [#114](https://github.com/node-saml/passport-saml/pull/114)

---

## v0.12.0 (2015-08-19)

#### 🚀 Minor Changes

- Support SHA256 signatures [#107](https://github.com/node-saml/passport-saml/pull/107)

---

## v0.11.1 (2015-08-18)

#### 🚀 Minor Changes

- Fixed broken validatePostRequest method; Added support for parsing se… [#106](https://github.com/node-saml/passport-saml/pull/106)

---

## v0.11.0 (2015-08-10)

#### 🚀 Minor Changes

- generateServiceProviderMetadata: remove callbackUrl dependency [#103](https://github.com/node-saml/passport-saml/pull/103)

#### 🐛 Bug Fixes

- Fixed an obscure bug in which certificates may not be found. [#104](https://github.com/node-saml/passport-saml/pull/104)
- skip KeyDescriptor if decryptionPvk is not provided [#102](https://github.com/node-saml/passport-saml/pull/102)

---

## v0.10.0 (2015-06-08)

#### 🚀 Minor Changes

- SessionIndex / WSO2 logout [#93](https://github.com/node-saml/passport-saml/pull/93)

#### 🐛 Bug Fixes

- Fix issue where query strings in entry points mess up entryPoint URLs [#92](https://github.com/node-saml/passport-saml/pull/92)

---

## v0.9.2 (2015-04-26)

#### 🐛 Bug Fixes

- Add Destination attribute to LogoutResponse [#87](https://github.com/node-saml/passport-saml/pull/87)

---

## v0.9.1 (2015-02-18)

_No changelog for this release._

---

## v0.9.0 (2015-02-05)

#### 🚀 Minor Changes

- Add parameter @ForceAuthn to SAML AuthnRequest. [#73](https://github.com/node-saml/passport-saml/pull/73)

---

## v0.8.0 (2015-01-23)

#### 🐛 Bug Fixes

- Use logoutUrl for generateLogoutRequest [#72](https://github.com/node-saml/passport-saml/pull/72)

---

## v0.7.0 (2015-01-13)

#### 🚀 Minor Changes

- add `passReqToCallback` option to be compatible with other strategies [#71](https://github.com/node-saml/passport-saml/pull/71)

---

## v0.6.2 (2015-01-06)

_No changelog for this release._

---

## v0.6.1 (2014-12-18)

#### 🚀 Minor Changes

- feat: allow the auth context to be configured [#67](https://github.com/node-saml/passport-saml/pull/67)

---

## v0.6.0 (2014-11-14)

#### 🚀 Minor Changes

- Ability to add additional query parameters in authorize, logout or all requests. This PR fixes #57. [#63](https://github.com/node-saml/passport-saml/pull/63)

#### 📚 Documentation

- Updated SamlStrategy example in README.md [#59](https://github.com/node-saml/passport-saml/pull/59)

---

## v0.5.3 (2014-09-11)

#### 🐛 Bug Fixes

- Issue with accented caracters in xml [#58](https://github.com/node-saml/passport-saml/pull/58)

---

## v0.5.2 (2014-07-02)

#### 🐛 Bug Fixes

- Improve error handling from Express [#51](https://github.com/node-saml/passport-saml/pull/51)

---

## v0.5.1 (2014-07-02)

_No changelog for this release._

---

## v0.5.0 (2014-07-01)

#### 🚀 Minor Changes

- Make CacheProvider async with callback argument [#46](https://github.com/node-saml/passport-saml/pull/46)
- Support for node id attribute variations (e.g. "ID", "Id", etc.) [#49](https://github.com/node-saml/passport-saml/pull/49)
- Support adding AttributeConsumingServiceIndex attribute in AuthnRequest [#44](https://github.com/node-saml/passport-saml/pull/44)

#### 🐛 Bug Fixes

- don't add begin, end certificate to document that already have them [#48](https://github.com/node-saml/passport-saml/pull/48)
- Support NameID without Format attribute [#45](https://github.com/node-saml/passport-saml/pull/45)

---

## v0.4.0 (2014-06-20)

#### 🐛 Bug Fixes

- Detect protocol if not provided, fixes #42 [#43](https://github.com/node-saml/passport-saml/pull/43)

---

## v0.3.0 (2014-06-09)

#### 🚀 Minor Changes

- Notbefore notonorafter add'l support [#38](https://github.com/node-saml/passport-saml/pull/38)

---

## v0.2.1 (2014-06-05)

_No changelog for this release._

---

## v0.2.0 (2014-06-02)

_No changelog for this release._

---

## v0.1.0 (2014-05-31)

#### 🚀 Minor Changes

- Many changes [#31](https://github.com/node-saml/passport-saml/pull/31)
- add NameID to profile, 2 bug fixes [#3](https://github.com/node-saml/passport-saml/pull/3)

#### 🔗 Dependencies

- Build issues caused by zlib [#9](https://github.com/node-saml/passport-saml/pull/9)

#### 🐛 Bug Fixes

- [**security**] Refuse messages with a signature that does not cover what is used [9ce5992](https://github.com/node-saml/passport-saml/commit/9ce59924ab849bb605ff7e406f1b5fcce09486bb)
- the hour in the time stamp is 2 hours ahead [#8](https://github.com/node-saml/passport-saml/pull/8)
- improve ADFS compatibility [#2](https://github.com/node-saml/passport-saml/pull/2)

---

## v0.0.3 (2012-07-06)

_No changelog for this release._
