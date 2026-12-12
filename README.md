# VulnWatch

An AI agent skill that turns raw CVE feeds into **prioritised, business-aware vulnerability intelligence**: contextual CVE bulletins and a Top 10 threat radar scored with CVSS v4.0, EPSS, CISA KEV and a risk-based (RBVM) score.

## The problem

Security teams face tens of thousands of new CVEs every year. CVSS alone says how severe a flaw *could* be, not how likely it is to be exploited, nor whether it touches the systems the business depends on. Without that context, teams either patch by severity and drown, or miss the handful of vulnerabilities that attackers are actually using.

## The solution

VulnWatch gives an AI agent a repeatable analyst workflow:

- **Collects** the facts from primary sources: NVD, vendor advisories, the CISA Known Exploited Vulnerabilities catalog and FIRST EPSS.
- **Scores** each CVE with a transparent RBVM formula: `CVSS + EPSS × 0.1 + KEV bonus + business-context bonus`, using a strict CVSS source hierarchy (vendor > NVD v4.0 > NVD v3.1 > CNA > estimate).
- **Contextualises** the impact for a configurable industry profile (generic by default; retail, healthcare, manufacturing and finance examples provided), and optionally cross-references an inventory file to say whether *your* deployed version is affected.
- **Finds detection content**: public Sigma, YARA and Splunk SPL rules, qualified so that a random blog post is never reported as a vetted rule.
- **Delivers** a bulletin or a Top 10 radar from consistent templates, flagging any unconfirmed value as `UNVERIFIED` instead of guessing.

It runs with two tools only: a web search tool for collection and a TypeScript sandbox for deterministic scoring. No other skill or external library is required.

```mermaid
flowchart LR
    U["/veille CVE or tech<br/>/radar period"] --> C
    subgraph C["1. Collect (web search)"]
        NVD["NVD"]
        KEV["CISA KEV"]
        EPSS["FIRST EPSS"]
        ADV["Vendor advisories"]
    end
    C --> E["2. Enrich<br/>CWE, exploitation status,<br/>detection rules"]
    E --> S["3. RBVM scoring<br/>CVSS hierarchy + EPSS + KEV<br/>+ business context<br/>(+ optional stack file)"]
    S --> D{Command}
    D -->|/veille| B["CVE bulletin"]
    D -->|/radar| R["Top 10 threat radar"]
```

## How to use

1. Load `SKILL.md` into an agent that has a web search tool and a TypeScript execution tool.
2. Optionally set your context once in the conversation:
   - an industry profile from `references/sector-profiles.md` (defaults to `generic`);
   - an inventory file based on `references/stack-template.yaml`.
3. Run a command:

| Command | Output |
|---|---|
| `/veille CVE-2021-44228` | Full bulletin on one CVE |
| `/veille Log4j` | Bulletin on the most pressing recent CVEs of a technology |
| `/radar` | Top 10 CVEs of the last 7 days |
| `/radar 30d` | Top 10 CVEs of the last 30 days |

Two lighter modes are described in `references/analyst-playbook.md`: `/stack-check [component]` and `/threat-brief [actor or campaign]`.

## A concrete example

`/veille CVE-2021-44228` (Log4Shell) with the fictional retail profile and the sample inventory file. EPSS collected on 2026-12-12.

```
🔔 VULNWATCH — CVE-2021-44228
Sector     : retail (fictional example profile)
Priority   : P1

📊 SCORING
  CVSS        : 10.0 (CRITICAL) — v3.1, source: Vendor: Apache
  Vector      : CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H
  EPSS        : 99.999% (percentile 1.00) — collected 2026-12-12
  CWE         : CWE-917, CWE-502, CWE-20
  CISA KEV    : YES (added 2021-12-10)
  Exploitation: ACTIVE

📈 RBVM SCORE
  Final: 13.10 (CVSS:10.0 + EPSS:+0.10 + KEV:+2.0 + Context:+1.0)

🏢 BUSINESS IMPACT (retail)
  Cloud and identity : IMPACTED — HIGH — Internet-facing Java apps may embed Log4j
  Point of sale      : UNKNOWN  — check POS vendor dependencies

🔧 STACK IMPACT
  Apache Log4j 2.17.1 — NOT_AFFECTED — fix: 2.17.1, 2.12.4, 2.3.2

🛡️ DETECTION
  Sigma : AVAILABLE — SigmaHQ repository
  SPL   : AVAILABLE — Splunk security content

📋 RECOMMANDATIONS
  1. Inventory every Java application and appliance embedding log4j-core < 2.17.1 — 24h
  2. Upgrade to 2.17.1 (Java 8), 2.12.4 (Java 7) or 2.3.2 (Java 6)
  3. Hunt for JNDI lookup strings in web and application logs
```

Because the sample inventory runs a fixed version, the stack shows `NOT_AFFECTED`; with version 2.14.1 the tool would be `VULNERABLE`, the context bonus would rise to +1.5 and the score to 13.60.

## Repository layout

```
SKILL.md                         Skill entry point (commands, workflow, rules)
references/
  analyst-playbook.md            Analyst method, extra modes, cross-cutting rules
  sector-profiles.md             Configurable industry profiles
  stack-template.yaml            Optional inventory file template (fictional tools)
  orchestration/                 /veille and /radar workflows, scoring, detection, stack mapping
  templates/                     Bulletin and radar templates
```

## En bref

Skill d'agent IA de veille vulnérabilités, pour n'importe quel secteur.
`/veille` produit un bulletin sur une CVE ou une technologie, `/radar` un Top 10 sur une période.
Chaque CVE est priorisée par un score RBVM : CVSS, EPSS, CISA KEV et impact métier.
Croisement facultatif avec votre stack et recherche de règles Sigma, YARA et SPL.
Aucune donnée inventée : toute valeur non confirmée est marquée `UNVERIFIED`.

## License

MIT © 2026 zigzagged530
