## [1.0.3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/1.0.2...1.0.3) (2026-12-17)


### Bug Fixes

* cache the JWKS per retrieval settings ([0f0b502](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/0f0b50260ddfb4560d0b8ede08a0ff75d3680cd0))
* share the JWKS load per cache entry and release it on a failed start ([4ab4e61](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/4ab4e612213ad90c8c91a6127788ef8d1b2cf9f0))

## [1.0.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/1.0.1...1.0.2) (2026-05-15)


### Bug Fixes

* Do not close the HTTP client for JWKS retrieve and apply HTTP options from configuration ([#3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/issues/3)) ([b4de0d2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/b4de0d2dcd853d9dfc976296374d786a3da82d92))

## [1.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/1.0.0...1.0.1) (2026-05-15)


### Bug Fixes

* JWKS resolution based on vertx to avoid thread blocked with Java IO ([#2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/issues/2)) ([0d0f503](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/0d0f503512fee5786aff4388dcbf7c632849f157))

# 1.0.0 (2026-04-21)


### Features

* Initial implementation of the Auth0 oauth2 resource ([6bdfcf3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/6bdfcf373b28e190a0c93dd85d3103fe984b09e8))
