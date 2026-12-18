## [2.0.3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/2.0.2...2.0.3) (2026-12-18)


### Bug Fixes

* **deps:** update gravitee-plugin-common-configurations to 1.5.2 ([47d8e48](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/47d8e48e71a0c76b3146c14ba1f7c92371b9e091))

## [2.0.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/2.0.1...2.0.2) (2026-12-17)


### Bug Fixes

* cache the JWKS per retrieval settings ([290c800](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/290c8004edd69afdcce3a9e4ceb37ea3a341345d))
* share the JWKS load per cache entry and release it on a failed start ([56e8d8e](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/56e8d8ed1b3650ddbd7eb9e28348f67869362eb8))

## [2.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/2.0.0...2.0.1) (2026-12-16)


### Bug Fixes

* verify the authorization server certificate and hostname by default ([4045c36](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/4045c366cd1a981e04ee8ab1caf20fb31c79f106))

# [2.0.0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/1.0.2...2.0.0) (2026-06-19)


### Features

* upgrade to vertx 5 ([88f65b0](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/88f65b037940421199b2f0e23ee7b94e9bdfe5f5))


### BREAKING CHANGES

* upgrade to vertx 5.x

## [1.0.2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/1.0.1...1.0.2) (2026-05-15)


### Bug Fixes

* Do not close the HTTP client for JWKS retrieve and apply HTTP options from configuration ([#3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/issues/3)) ([b4de0d2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/b4de0d2dcd853d9dfc976296374d786a3da82d92))

## [1.0.1](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/compare/1.0.0...1.0.1) (2026-05-15)


### Bug Fixes

* JWKS resolution based on vertx to avoid thread blocked with Java IO ([#2](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/issues/2)) ([0d0f503](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/0d0f503512fee5786aff4388dcbf7c632849f157))

# 1.0.0 (2026-04-21)


### Features

* Initial implementation of the Auth0 oauth2 resource ([6bdfcf3](https://github.com/gravitee-io/gravitee-resource-oauth2-provider-auth0/commit/6bdfcf373b28e190a0c93dd85d3103fe984b09e8))
