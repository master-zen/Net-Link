# Surge

Read the [repository disclaimer](../README.md#disclaimer) before using any distributed configuration.

- [Modules](Module/)
- [Rules](Rules/)
- [Icons](Icon/)
- [Icon index](Icon.json)
- [Runtime scripts](Scripts/)

## Advertising module scopes

Enable App Start Up AD Blacklist for dedicated opening-screen advertising, General AD Blacklist for advertising endpoint and web filtering; configure the independent `AdblockSet.list` separately with `no-resolve` for domain and IP blocking, and the relevant individual application modules for in-app advertising. Shared transport and mixed-purpose response handlers are retained only where their reviewed responsibilities require them.

## Distribution

Use the published main-branch subscription URLs. Outputs are generated, checked for scope and dependencies, and validated before distribution. Filtering is best-effort and may affect normal functionality; disable any component that causes unintended behavior.
