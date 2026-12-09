## 7.0.3 (2026-12-15)

[SECURITY] Only skip the login request token for Shibboleth logins (reported by kta1kri, https://github.com/kta1kri)

## 6.2.0 (2023-03-29)

[DOCS] Update BE_fetchUserIfNoSession description to include login_status parameter
[TASK] Add login_status parameter to redirect URL
[TASK] Remove cookie code block in isShibbolethLogin() method
[TASK] Add return type declaration to showLogoutAction method

## 6.1.1 (2023-01-20)

[BUGFIX] Apply HMAC-signing to login pid parameter

## 6.0.0 (2022-12-14)

[TASK] Correctly look up and create frontend user groups
[TASK] Fix auth info configuration
[TASK] Remove deprecated stop action exception
[BUGFIX] Remove unnecessary response logout action
[TASK] TYPO3 rector
[TASK] Increase TYPO3 compatibility
