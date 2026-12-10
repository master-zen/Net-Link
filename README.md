# Disclaimer

**Personal-use repository. No service commitment. Use at your own risk.**

Net-Link is an independently maintained repository created primarily for the maintainer's own personal use. Public access is provided for convenience only. Public availability does not constitute an offer of a commercial or managed service, a service-level agreement, a commitment to maintain the repository, or a promise of support, updates, continuity, availability, or compatibility. Others may access and use the distributed materials only to the extent permitted by applicable law and the relevant license or other authorization.

## No warranties

To the fullest extent permitted by applicable law, all materials, including rules, modules, scripts, subscriptions, configuration files, icons, documentation, and generated outputs, are provided **"AS IS" and "AS AVAILABLE," without warranties of any kind**, whether express, implied, statutory, or otherwise. This includes, without limitation, warranties of merchantability, fitness for a particular purpose, title, non-infringement, accuracy, completeness, reliability, availability, security, compatibility, and freedom from defects. The maintainer does not warrant that filtering will be effective, that any particular advertising will be removed, or that normal application, website, network, or device functionality will remain unaffected.

## No duty of support or maintenance

The maintainer assumes no voluntary obligation to provide technical support, investigate reports, respond to requests, resolve defects, provide security fixes, preserve historical versions, or continue developing, hosting, updating, or distributing any material. Files, behavior, subscriptions, and availability may change, be suspended, or be discontinued at any time, with or without notice. Automated updates and validation are engineering safeguards, not service guarantees.

## User responsibility and limitation of liability

Users are responsible for independently evaluating the materials and their suitability, verifying their configuration, maintaining backups, protecting credentials and sensitive information, complying with applicable laws and third-party terms, and deciding whether to enable traffic interception, certificate trust, scripts, or other network modifications. Such modifications may disrupt connectivity, authentication, payments, media playback, or other services. Users should test changes in a controlled environment and disable or remove any component that causes unintended behavior.

To the maximum extent permitted by applicable law, the maintainer and contributors shall not be liable for any claims, losses, or damages arising out of or relating to access to, use of, inability to use, modification of, distribution of, or reliance on the materials, whether based on contract, tort (including negligence), strict liability, or any other legal theory, including direct, indirect, incidental, special, consequential, exemplary, or punitive damages, loss of data, revenue, profits, goodwill, business interruption, security incidents, or service disruption, even if advised of the possibility of such damages. Nothing in this disclaimer excludes or limits liability, remedies, or rights that cannot lawfully be excluded or limited.

## Third-party rights and independence

Net-Link is not affiliated with, endorsed by, or sponsored by the applications, services, or companies referenced in its materials unless expressly stated otherwise. Third-party names and marks belong to their respective owners. Third-party materials remain subject to their applicable licenses and notices; this disclaimer does not override those terms, grant additional rights, or replace required attribution. No blanket license to redistribute third-party materials is granted by public access to this repository.

---

# Net-Link

A personal network configuration and distribution repository containing curated rule lists, Surge modules, compatible Clash rule payloads, runtime scripts, icons, and tracker subscriptions.

## Capabilities

| Component | Scope |
|---|---|
| [Surge modules](Surge/Module/) | Opening-screen advertising, application-specific advertising, and shared web and network advertising filters. |
| [Surge rules](Surge/Rules/) | Domain, IP, DNS-related, and tracker rule lists. |
| [Clash rules](Clash/Rules/) | Independently generated compatible rule payloads. |
| [Runtime scripts](Surge/Scripts/) | Client-side response and request processing where declarative rules are insufficient. |
| [Surge icons](Surge/Icon.json) | Generated icon index and associated assets. |
| [Tracker subscriptions](Trackers/Trackers.txt) | Normalized, deduplicated tracker URLs. |

## Advertising architecture

- **App Start Up AD Blacklist:** Dedicated opening-screen and startup advertising, including reviewed preload mechanisms.
- **Application-specific AD Blacklists:** Reviewed advertising endpoints and response fields associated with individual applications.
- **General AD Blacklist:** Common advertising endpoints and web advertising filters. Use the independent `Surge/Rules/AdblockSet.list` separately for domain and IP blocking.

Enable the relevant layers together for the intended coverage. Ownership is assigned by advertising function rather than simply by hostname. Shared transport and mixed-purpose endpoints may require separate, narrowly scoped handlers. General rules are prevented from masking reviewed application-specific responses where identified by validation.

## Development and integration

1. **Intake and review:** Candidate configurations are collected, parsed, classified by function, and reviewed for scope and provenance. Unverified executable code and ambiguous rules are not automatically admitted.
2. **Normalization and integration:** Rules are normalized, deduplicated, assigned to the appropriate module, checked against protected functionality, and integrated using deterministic generators. Mixed-purpose endpoints are handled at the narrowest practical field or request boundary.
3. **Validation:** Automated checks cover format, syntax, dependency availability, rule ownership, overlapping patterns, protected routes, and regression cases. Shared protocol requirements are explicitly reviewed rather than removed indiscriminately.
4. **Release and distribution:** Only approved distribution assets and user-facing documentation are published. Engineering inputs, source inventories, audit data, and build infrastructure are maintained separately.
5. **Continuous maintenance:** Scheduled and change-triggered workflows rebuild eligible outputs, repeat validation, and verify published content. Changes requiring additional review are withheld from automatic integration.

These processes reduce avoidable errors but do not establish exhaustive coverage, prove compatibility with every application version, or guarantee uninterrupted operation.

## Subscription and use

Use the repository's published subscription URLs rather than copying generated files into independent configurations. Configure HTTPS interception only where required and only on devices and traffic you are authorized to manage. Review the [Surge module index](Surge/Module/) for current distribution paths.

Applicable third-party license and attribution notices accompany the relevant materials.
