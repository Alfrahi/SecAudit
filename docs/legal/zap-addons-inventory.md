# ZAP add-on and OWASP catalogue inventory

Review date: 2026-12-18

Distribution reviewed: the unmodified OWASP ZAP 2.17.0 distribution installed by
`scripts/fetch_tools.py` from the archive pinned in `audit/toolchain.json`.

This document records source and license evidence for legal review. It is a
factual inventory, not a legal opinion or a change to the project's licensing.

## ZAP add-ons

ZAP core is licensed under Apache-2.0. License texts for embedded GPL/LGPL
components are retained in the upstream distribution under `tools/zap/license/`
and in the pinned release archive. License and notice files present inside
individual add-on archives also remain unmodified. The add-on declarations below
do not claim to describe every separately licensed third-party component bundled
inside an add-on.

The table covers exactly 48 `.zap` files under `tools/zap/plugin/`, excluding
`Readme.txt`. Add-on names, versions, maturity channels, and source repositories
come from each archive's `ZapAddOn.xml`. Those XML manifests contain no
`<license>` element, so the declared-license column cites the root `LICENSE` of
the add-on's upstream source repository instead. The license links are pinned to
the repository revisions checked on the review date: 46 add-ons use
`zap-extensions`, one uses `zap-core-help`, and one uses `zap-hud`.

| Add-on | Bundled archive | Version | Channel | Upstream source | Declared license |
|---|---|---:|---|---|---|
| Alert Filters | `alertFilters-release-26.zap` | 26 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Active scanner rules | `ascanrules-release-78.zap` | 78 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Authentication Helper | `authhelper-beta-0.34.0.zap` | 0.34.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Automation Framework | `automation-beta-0.58.0.zap` | 0.58.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Forced Browse | `bruteforce-beta-20.zap` | 20 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Call Home | `callhome-release-0.20.0.zap` | 0.20.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Client Side Integration | `client-alpha-0.20.0.zap` | 0.20.0 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Common Library | `commonlib-release-1.39.0.zap` | 1.39.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Database | `database-alpha-0.9.0.zap` | 0.9.0 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Diff | `diff-beta-18.zap` | 18 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Directory List v1.0 | `directorylistv1-release-9.zap` | 9 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| DOM XSS Active scanner rule | `domxss-release-23.zap` | 23 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Encoder | `encoder-release-1.8.0.zap` | 1.8.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Import/Export | `exim-beta-0.16.0.zap` | 0.16.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Value Generator | `formhandler-beta-6.8.0.zap` | 6.8.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Fuzzer | `fuzz-beta-13.16.0.zap` | 13.16.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Getting Started with ZAP Guide | `gettingStarted-release-20.zap` | 20 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| GraalVM JavaScript | `graaljs-alpha-0.12.0.zap` | 0.12.0 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| GraphQL Support | `graphql-alpha-0.29.0.zap` | 0.29.0 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Help - English | `help-release-22.zap` | 22 | release | [zap-core-help][zap-core-help] | [Apache-2.0][zap-core-help-license] |
| HUD - Heads Up Display | `hud-beta-0.19.0.zap` | 0.19.0 | beta | [zap-hud][zap-hud] | [Apache-2.0][zap-hud-license] |
| Insights | `insights-alpha-0.0.1.zap` | 0.0.1 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Invoke Applications | `invoke-beta-17.zap` | 17 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Network | `network-beta-0.25.0.zap` | 0.25.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| OAST Support | `oast-beta-0.24.0.zap` | 0.24.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Online menus | `onlineMenu-release-15.zap` | 15 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| OpenAPI Support | `openapi-beta-48.zap` | 48 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Postman Support | `postman-alpha-0.9.0.zap` | 0.9.0 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Passive Scanner | `pscan-alpha-0.6.0.zap` | 0.6.0 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Passive scanner rules | `pscanrules-release-70.zap` | 70 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Quick Start | `quickstart-release-53.zap` | 53 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Replacer | `replacer-release-21.zap` | 21 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Report Generation | `reports-release-0.43.0.zap` | 0.43.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Requester | `requester-beta-7.9.0.zap` | 7.9.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Retest | `retest-alpha-0.11.0.zap` | 0.11.0 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Retire.js | `retire-release-0.52.0.zap` | 0.52.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Reveal | `reveal-release-10.zap` | 10 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Scan Policies | `scanpolicies-alpha-0.7.0.zap` | 0.7.0 | alpha | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Script Console | `scripts-release-45.17.0.zap` | 45.17.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Selenium | `selenium-release-15.43.0.zap` | 15.43.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Sequence | `sequence-beta-9.zap` | 9 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| SOAP Support | `soap-beta-29.zap` | 29 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Spider | `spider-release-0.18.0.zap` | 0.18.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Ajax Spider | `spiderAjax-release-23.29.0.zap` | 23.29.0 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Tips and Tricks | `tips-beta-16.zap` | 16 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Linux WebDrivers | `webdriverlinux-release-169.zap` | 169 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| WebSockets | `websocket-release-35.zap` | 35 | release | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |
| Zest - Graphical Security Scripting Language | `zest-beta-48.11.0.zap` | 48.11.0 | beta | [zap-extensions][zap-extensions] | [Apache-2.0][zap-extensions-license] |

[zap-extensions]: https://github.com/zaproxy/zap-extensions/
[zap-extensions-license]: https://github.com/zaproxy/zap-extensions/blob/de74c491ce4e02b75be6acc834bd12cdfe758260/LICENSE
[zap-core-help]: https://github.com/zaproxy/zap-core-help/
[zap-core-help-license]: https://github.com/zaproxy/zap-core-help/blob/4174168ec61233e5eda129f21d0aa74bbd39a9db/LICENSE
[zap-hud]: https://github.com/zaproxy/zap-hud/
[zap-hud-license]: https://github.com/zaproxy/zap-hud/blob/00540c3ccc2c2c37372ecc5dd20935fec38a255e/LICENSE

## CC BY-SA catalogue extracts

The four tracked JSON files below record their own upstream source and release.
The corresponding upstream `License.md` at each release declares Creative
Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0).

| Tracked extract | Upstream standard | Source and release | Additional revision data in file | Extracted content |
|---|---|---|---|---|
| `audit/lib/catalog/masvs_v2.json` | OWASP MASVS 2.1.0 | [OWASP/masvs][masvs], `v2.1.0` | No commit field | 24 controls: identifiers, groups, and statements |
| `audit/lib/catalog/mastg_v2_android.json` | OWASP MASTG 2.0.0 (Android) | [OWASP/mastg][mastg], `v2.0.0` | `tag_commit_sha: 990472dc`; `master_commit_sha: e8183038` | 114 tests (100 active, 14 placeholders): identifiers, titles, MASWE mappings, test types, and status |
| `audit/lib/catalog/mastg_v2_ios.json` | OWASP MASTG 2.0.0 (iOS) | [OWASP/mastg][mastg], `v2.0.0` | No commit field | 24 active tests: identifiers, titles, MASWE mappings, test types, and status |
| `audit/lib/catalog/maswe_v1.json` | OWASP MASWE 1.0.0 | [OWASP/maswe][maswe], `v1.0.0` | `commit_sha: 308b82b4` | 78 weaknesses: identifiers, titles, MASVS mappings, and CWE mappings |

[masvs]: https://github.com/OWASP/masvs
[mastg]: https://github.com/OWASP/mastg
[maswe]: https://github.com/OWASP/maswe

License evidence:

- MASVS: <https://github.com/OWASP/masvs/blob/v2.1.0/License.md>
- MASTG (both platform extracts): <https://github.com/OWASP/mastg/blob/v2.0.0/License.md>
- MASWE: <https://github.com/OWASP/maswe/blob/v1.0.0/License.md>

### Questions for counsel

For each extract, counsel should determine whether the selected identifiers,
titles, statements, and cross-reference mappings are factual extracts,
reproduced licensed material, adapted material, or a combination. The review
should specify any required attribution, modification notices, license-text or
license-link retention, share-alike or adapter's-license terms, and whether a
file-specific licensing notice is needed alongside the project's Apache-2.0
statement.

Counsel should also confirm that redistributing the unmodified ZAP add-on
archives with their retained upstream license and notice material satisfies the
applicable add-on and embedded-component terms. `NOTICE` and `LICENSE` should
remain unchanged unless that review produces a written recommendation to amend
them.
