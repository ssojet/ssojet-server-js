# Changelog

All notable changes to this project are documented in this file.
This file is maintained by [release-please](https://github.com/googleapis/release-please)
from [Conventional Commits](https://www.conventionalcommits.org/).

## [0.4.0](https://github.com/ssojet/ssojet-server-js/compare/server-js-v0.3.0...server-js-v0.4.0) (2026-12-17)


### Features

* full Management API coverage with retries and safe encoding ([6ad7517](https://github.com/ssojet/ssojet-server-js/commit/6ad7517285c40d6d73ff47177930209b74065388))
* full Management API, verifyWebhook and stricter ID-token checks ([08402fc](https://github.com/ssojet/ssojet-server-js/commit/08402fc8e909d6e9d07a163a00c8212eee2303bd))
* verifyWebhook for Standard Webhooks signatures ([0ef0af5](https://github.com/ssojet/ssojet-server-js/commit/0ef0af5597ab8d6b9be4c18e2bed0a16bc086383))


### Bug Fixes

* **jwks:** require exp and iat in ID tokens ([0b50c8d](https://github.com/ssojet/ssojet-server-js/commit/0b50c8dbfbd3c3ab4968d79a3d62b9d9a6c44b22))
* **management:** keep 0.3.0 default behaviour for existing callers ([37b6db7](https://github.com/ssojet/ssojet-server-js/commit/37b6db720ddd38f9de43f66e795f416cc80d900e))

## [0.3.0](https://github.com/ssojet/ssojet-server-js/compare/server-js-v0.2.0...server-js-v0.3.0) (2026-12-15)


### Features

* Management API client for organizations, members, roles and invitations ([df68d7c](https://github.com/ssojet/ssojet-server-js/commit/df68d7cc8d7c25dbd87c496c2aaaec6ff91f2dba))
* Management API client for organizations, members, roles and invitations ([ef999be](https://github.com/ssojet/ssojet-server-js/commit/ef999beccd0c9c255260a7b4856bd4f80f35e68b))
* optional issuer for /v1/ and custom-issuer projects ([588b737](https://github.com/ssojet/ssojet-server-js/commit/588b73716256a41c784f5ec2d7289f3b262810f8))
* optional issuer for /v1/ and custom-issuer projects ([e7010fe](https://github.com/ssojet/ssojet-server-js/commit/e7010fe2be146997d6e4830a83d167229eb373b8))


### Bug Fixes

* trim API URL slashes in linear time ([ae520e2](https://github.com/ssojet/ssojet-server-js/commit/ae520e2d00269d0d311eb55549d1846fc09fa197))

## [0.2.0](https://github.com/ssojet/ssojet-server-js/compare/server-js-v0.1.1...server-js-v0.2.0) (2026-12-09)


### Features

* ship a CommonJS build next to ESM ([88469ff](https://github.com/ssojet/ssojet-server-js/commit/88469ff5f9fd8d4b3784ed5487d1344ec873d7ab))

## 0.1.1 (2026-07-21)

### Documentation

* Refresh README (platforms, docs links, badges).

## 0.1.0 (2026-07-21)

### Features

* Initial release: framework-free OpenID Connect engine for SSOJet that runs on
  any Web Standards runtime.
