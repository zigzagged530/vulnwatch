# Template — Bulletin VulnWatch

Utiliser ce template pour produire un bulletin complet sur une CVE ou une technologie (`/veille`).
Remplacer tous les placeholders entre crochets `[ ]`. Une valeur introuvable s'écrit `UNVERIFIED`. Jamais de donnée opérationnelle réelle (adresse IP, nom d'hôte, nom de personne).

```
🔔 VULNWATCH — [CVE_ID]
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Date       : [BULLETIN_DATE]
Analyst    : [ANALYST_PLACEHOLDER]
Reference  : [INTERNAL_REFERENCE_ID]
Sector     : [SECTOR_PROFILE]
Priority   : [P1|P2|P3|P4]

📋 RÉSUMÉ
  [2-3 phrases : nature de la faille, vecteur d'attaque, impact potentiel pour le secteur]

📊 SCORING
  CVSS        : [SCORE] ([SEVERITY]) — v[CVSS_VERSION], source: [CVSS_SOURCE]
  Vector      : [CVSS_VECTOR]
  EPSS        : [PROBABILITY]% (percentile [PERCENTILE]) — collected [EPSS_DATE]
  CWE         : [CWE_IDS]
  CISA KEV    : [YES/NO] (added [KEV_DATE])
  Exploitation: [ACTIVE/POC/THEORETICAL/NONE]

📈 RBVM SCORE
  Final: [RBVM_FINAL] (CVSS:[RBVM_CVSS] + EPSS:+[RBVM_EPSS] + KEV:+[RBVM_KEV] + Context:+[RBVM_CONTEXT])

🏢 BUSINESS IMPACT ([SECTOR_PROFILE])
  [DOMAIN_LABEL_1] : [STATUS] — [LEVEL] — [DETAIL]
  [DOMAIN_LABEL_2] : [STATUS] — [LEVEL] — [DETAIL]
  [... une ligne par domaine du profil sectoriel]

🔧 STACK IMPACT
  [TOOL] [DEPLOYED_VERSION] — [VULNERABLE/NOT_AFFECTED/INVESTIGATING] — fix: [FIXED_VERSIONS]
  (ou : Not assessed (no stack file provided))

🛡️ DETECTION
  Sigma : [AVAILABLE/COMMUNITY/NOT_FOUND] — [SIGMA_REF]
  YARA  : [AVAILABLE/COMMUNITY/NOT_FOUND] — [YARA_REF]
  SPL   : [AVAILABLE/COMMUNITY/NOT_FOUND] — [SPL_REF]
  SOAR  : [AVAILABLE/COMMUNITY/NOT_FOUND] — [SOAR_REF]

📋 RECOMMANDATIONS
  1. [Action immédiate — délai]
  2. [Mitigation temporaire si le correctif n'est pas applicable]
  3. [Détection à déployer ou à vérifier]
  4. [Impact conformité, selon le profil sectoriel]

🔗 RELATED CVEs (si /veille sur une technologie)
  | CVE | CVSS | EPSS | KEV | RBVM |

🔗 SOURCES
  - [Source primaire : NVD ou avis éditeur]
  - [CISA KEV]
  - [FIRST EPSS]
  - [CERT / source CTI]

🏷️ TAGS
  [TAGS]

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

---

### Notes pour l'analyste
1. Les scores viennent de `run_typescript` (voir `orchestration/scoring.md`) : ne pas les recalculer à la main.
2. EPSS : https://api.first.org/data/v1/epss?cve=[CVE_ID] ; toujours dater la valeur.
3. CISA KEV : https://www.cisa.gov/known-exploited-vulnerabilities-catalog
4. Citer au moins trois sources distinctes, dont une source primaire.
5. Les lignes d'impact métier suivent les domaines du profil sectoriel choisi (`sector-profiles.md`).
6. Une règle `COMMUNITY` porte la mention « to be reviewed before deployment ».
