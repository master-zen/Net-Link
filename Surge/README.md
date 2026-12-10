# Surge

Read the [repository disclaimer](../README.md#disclaimer) before using any distributed configuration.

- [Modules](Module/)
- [Rules](Rules/)
- [Icons](Icon/)
- [Icon index](Icon.json)
- [Runtime scripts](Scripts/)

## Advertising module scopes

All advertising network rules are owned by `Surge/Rules/AdblockSet.list`. Install it once in the main profile with `REJECT,no-resolve`. Advertising modules own only application-layer functions: URL/Body/Header Rewrite, Map Local, Script and MITM. The publishing pipeline transfers reviewed network rules, deduplicates exact entries and covered domains, preserves reviewed response-scope exclusions and rejects remaining module routing rules or unreviewed route collisions.

Existing conditional UDP rules retain their original domain, protocol and port conditions in the Surge ruleset; they are not whole-domain blocks. They apply whenever the ruleset is enabled, even if the corresponding app module is disabled. The Clash DNS/domain/IP list remains independent of Surge-specific module transport rules. `pre-matching` is not permitted inside an external ruleset; the migration does not globally enable pre-matching or extended matching.

Enable App Start Up AD Blacklist for dedicated opening-screen filtering, General AD Blacklist for common advertising endpoints and web filtering, and individual application modules for in-app filtering. Unadmitted upstream entries are review candidates, not automatically classified as dangerous. Review path/action safety, response schemas and script provenance separately before admission.

## Distribution

Use the published main-branch subscription URLs. Outputs are generated, checked for scope and dependencies, and validated before distribution. Filtering is best-effort and may affect normal functionality; disable any component that causes unintended behavior.
