# Template — Threat Radar

Utiliser ce template pour produire le Top 10 des CVE à traiter sur une période (`/radar`).
Remplacer tous les placeholders entre crochets `[ ]`. Une valeur introuvable s'écrit `UNVERIFIED`.

```
📡 THREAT RADAR — [DATE_START] → [DATE_END]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Period     : [PERIOD]
Sector     : [SECTOR_PROFILE]
Analyst    : [ANALYST_PLACEHOLDER]
Date       : [RADAR_DATE]

📊 EXECUTIVE SUMMARY
  [3-4 lignes : situation de la période, nombre de nouvelles entrées KEV,
   CVE la plus prioritaire et son score RBVM. Si moins de 10 CVE qualifiées,
   l'écrire ici.]

🔴 TOP 10 CVEs
  [TOP10_TABLE — tableau produit par run_typescript (radar.workflow.v3.md)]

  Business impact format : [DOMAIN_ID]:[LEVEL]
  RBVM = CVSS + EPSS×0.1 + KEV (+2.0) + Context (+0.25 à +1.5)
  Urgency : IMMEDIATE | HIGH | MEDIUM | LOW | MONITOR

🛡️ DETECTION COVERAGE
  [CVE_ID] — Sigma [✓/~/–] · YARA [✓/~/–] · SPL [✓/~/–]
  (✓ AVAILABLE, ~ COMMUNITY, – NOT_FOUND)

📈 TENDANCES
  New KEV entries          : [COUNT]
  Qualified CVEs           : [QUALIFIED] / [CANDIDATES] candidates
  Average CVSS             : [AVG_CVSS]
  Average EPSS             : [AVG_EPSS]%
  Public exploits          : [COUNT] ([CVE_LIST])
  Active campaigns         : [COUNT] ([CAMPAIGN_NAMES])

🏢 FOCUS SECTEUR ([SECTOR_PROFILE])
  [2-3 paragraphes reliant les CVE du Top 10 aux domaines métier du profil.]

📋 ACTIONS RECOMMANDÉES
  🔴 CRITIQUE
  1. [ACTION] — [CVE_ID] — Échéance : [DATE] — Owner : [TEAM_PLACEHOLDER]
  🟡 ÉLEVÉE
  2. [ACTION] — [CVE_ID] — Échéance : [DATE] — Owner : [TEAM_PLACEHOLDER]
  🟢 MOYENNE
  3. [ACTION] — [CVE_ID] — Échéance : [DATE] — Owner : [TEAM_PLACEHOLDER]
  🔵 À SURVEILLER
  4. [ACTION] — [CONTEXTE]

🔗 SOURCES
  - NVD : https://nvd.nist.gov
  - CISA KEV : https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  - FIRST EPSS : https://www.first.org/epss/
  - [CERT national / avis éditeurs / sources CTI utilisées]
  - [Flux indisponibles lors de la collecte, le cas échéant]

🏷️ TAGS
  [TAG_1], [TAG_2], [TAG_3]

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

---

### Notes pour l'analyste
1. Le Top 10 est classé par score RBVM décroissant, tel que produit par `run_typescript`.
2. Viser, si possible, au moins une CVE de chaque catégorie : nouvelle entrée KEV, forte progression EPSS, impact critique sur un domaine du profil, campagne active.
3. Chaque action est précise, priorisée, avec une échéance et une équipe responsable (placeholder).
4. Le focus secteur relie explicitement les CVE aux domaines du profil sectoriel.
5. Conserver l'historique des radars pour suivre les tendances d'une période à l'autre.
