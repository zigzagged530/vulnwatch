---
name: vulnwatch
description: |
  Veille vulnérabilités et threat intelligence contextualisées pour un secteur paramétrable. Produit des bulletins CVE (/veille) et un radar Top 10 (/radar) avec CVSS v4.0, EPSS, CISA KEV, score RBVM, croisement optionnel avec la stack et recherche de règles de détection. Utiliser pour « bulletin sur Log4j », « top CVE de la semaine », « cette CVE nous concerne-t-elle ? ».
---

# VulnWatch v3

Skill de **veille vulnérabilités** et d'**intelligence menace** pour une équipe sécurité, quel que soit son secteur d'activité.
Le secteur est un **paramètre** : il détermine les domaines métier sur lesquels l'impact est évalué et le bonus de contexte du score RBVM (voir `references/sector-profiles.md`). Le retail sert d'exemple d'illustration fictif.

**Architecture v3 : implémentation directe.** Le skill n'appelle aucun autre skill. Il n'utilise que deux outils :
- `webSearch` pour la collecte (NVD, CISA KEV, EPSS, avis éditeurs, dépôts de règles de détection) ;
- `run_typescript` pour le traitement déterministe (normalisation, hiérarchie CVSS, score RBVM, croisement avec la stack, classement, mise en forme des tableaux).

```
Ce skill FAIT :
✓ Produire un bulletin complet sur une CVE ou une technologie (/veille)
✓ Produire un radar Top 10 des CVE sur une période (/radar)
✓ Contextualiser l'impact pour les domaines métier du secteur choisi
✓ Intégrer CVSS v4.0 (ou v3.1 à défaut), EPSS et le statut CISA KEV
✓ Calculer un score RBVM avec hiérarchie des sources CVSS (A5, B3)
✓ Croiser avec un fichier de stack OPTIONNEL fourni par l'utilisateur (B1)
✓ Rechercher des règles de détection publiques : Sigma, YARA, SPL, playbooks SOAR (B2)
✓ Valider la structure des données avant scoring (A3)
✓ Gérer les erreurs avec retries et sources de repli (A4)

Ce skill NE FAIT PAS :
✗ Exécuter des playbooks de réponse ou des actions sur les systèmes (périmètre SOAR / exploitation)
✗ Tenir à jour la documentation de la stack (périmètre gestion de configuration / CMDB)
✗ Faire du triage d'alertes ou de l'investigation SOC (périmètre SOC)
```

---

## Commandes

| Commande | Description | Workflow | Livrable |
|---|---|---|---|
| `/veille [techno ou CVE]` | Bulletin complet sur une CVE ou toutes les CVE récentes d'une technologie | `references/orchestration/veille.workflow.v3.md` | Bulletin (`templates/vulnwatch_bulletin.md`) |
| `/radar [période]` | Top 10 des CVE à traiter sur la période (défaut `7d`) | `references/orchestration/radar.workflow.v3.md` | Radar (`templates/threat_radar.md`) |

Modes complémentaires, décrits dans `references/analyst-playbook.md` : `/stack-check [composant]` (vérification express d'un composant) et `/threat-brief [acteur, campagne ou secteur]` (briefing condensé). Ils réutilisent les mêmes briques de collecte et de scoring.

**Exemples**
- `/veille CVE-2021-44228` : bulletin sur Log4Shell
- `/veille Log4j` : bulletin sur les vulnérabilités récentes de Log4j
- `/radar` : Top 10 des 7 derniers jours
- `/radar 30d` : Top 10 des 30 derniers jours

**Paramètres de contexte (facultatifs, à donner une fois dans la conversation)**
- `secteur` : un profil de `references/sector-profiles.md` (`generic` par défaut, `retail` en exemple) ou un profil décrit par l'utilisateur.
- `stack` : un fichier au format `references/stack-template.yaml`. Sans fichier, la section « Stack impact » indique `Not assessed (no stack file provided)`.

---

## Workflow v3

```
Utilisateur → vulnwatch
    ↓
[webSearch]       Collecte : NVD, CISA KEV, EPSS, avis éditeur
    ↓
[webSearch]       Enrichissement : CWE, exploitation, règles de détection
    ↓
[run_typescript]  Hiérarchie CVSS, score RBVM, croisement stack, classement
    ↓
vulnwatch         Rédaction du livrable à partir du template
```

### Étape 0 — Détection de commande
1. Commande explicite (`/veille …`, `/radar …`) : lancer le workflow correspondant.
2. Intention implicite (« bulletin sur Log4j », « top CVE de la semaine ») : proposer la commande et attendre la confirmation.
3. Commande inconnue : lister les commandes disponibles.
4. Si le secteur n'est pas connu : utiliser le profil `generic` et l'indiquer dans le livrable.

### Étape 1 — Collecte (webSearch)
- `/veille` : fiche NVD de la CVE (ou des CVE de la technologie), avis éditeur, entrée CISA KEV, score EPSS.
- `/radar` : CVE publiées ou mises à jour sur la période, ajouts récents au catalogue CISA KEV, CVE dont l'EPSS a fortement progressé.
- Le détail des requêtes et des sources de repli est dans les fichiers de workflow.

### Étape 2 — Enrichissement (webSearch)
- Scores CVSS par source (éditeur, NVD v4.0, NVD v3.1, CNA), vecteur, CWE.
- EPSS (probabilité et percentile), statut KEV et date d'ajout.
- Statut d'exploitation : `ACTIVE` (KEV ou source CTI fiable), `POC` (preuve de concept publique), `THEORETICAL`, `NONE`.
- Règles de détection publiques (voir `references/orchestration/detection.md`).

### Étape 3 — Traitement (run_typescript)
- Hiérarchie CVSS (B3) et score RBVM (A5) : `references/orchestration/scoring.md`.
- Impact par domaine métier du profil sectoriel, puis bonus de contexte.
- Croisement avec la stack si un fichier est fourni (B1) : `references/orchestration/stack-mapping.md`.
- `/radar` : tri par score RBVM décroissant et sélection du Top 10.

### Étape 4 — Livrable
- Remplir le template, rédiger les parties narratives (résumé, focus secteur, recommandations).
- Vérifier qu'aucun placeholder n'est resté vide et que la section confidentialité est respectée.
- Toute valeur non confirmée par une source est marquée `UNVERIFIED`, jamais inventée.

---

## Scoring RBVM

```
Score final = CVSS_base + (EPSS × 0.1) + Bonus_KEV + Bonus_contexte
```

- `CVSS_base` : score retenu selon la hiérarchie B3 (0-10).
- `EPSS` : probabilité d'exploitation à 30 jours (0-1), pondérée par 0.1.
- `Bonus_KEV` : +2.0 si la CVE figure au catalogue CISA KEV.
- `Bonus_contexte` : +1.5 (CRITICAL), +1.0 (HIGH), +0.5 (MEDIUM), +0.25 (LOW), selon l'impact le plus élevé constaté sur les domaines métier du profil sectoriel.

### Hiérarchie CVSS (B3)
1. Score de l'éditeur (avis de sécurité officiel)
2. NVD CVSS v4.0
3. NVD CVSS v3.1
4. CNA (CVE Numbering Authority)
5. Estimation argumentée, marquée `ESTIMATED`, si aucune source officielle

---

## Gestion des erreurs (A4)

- **Retries** : 3 tentatives par requête de collecte, en reformulant la requête à chaque essai.
- **Sources de repli** : si NVD ne répond pas, utiliser l'avis éditeur, puis OpenCVE ou CVE.org pour la description et les scores.
- **Dégradation explicite** : une donnée introuvable est marquée `UNVERIFIED` et le livrable le signale. Le skill n'utilise jamais de liste de CVE par défaut ni de valeur inventée.
- **Radar incomplet** : si moins de 10 CVE qualifiées sont trouvées, le radar en présente moins et l'indique dans l'executive summary.

---

## Confidentialité

- Jamais de données opérationnelles réelles dans les livrables : adresses IP, noms d'hôtes, noms de personnes, identifiants internes.
- Les exemples utilisent des placeholders : `[CVE_ID]`, `[TECHNO_NAME]`, `[ANALYST_PLACEHOLDER]`, `[INTERNAL_REFERENCE_ID]`.
- Si l'utilisateur fournit des données réelles (fichier de stack, inventaire), elles servent au calcul mais ne sont jamais reproduites telles quelles : le livrable cite la catégorie et la version, pas le nom d'hôte.

---

## Langues

- Échanges : français
- Livrables techniques : anglais
- Libellés : titres en français, contenu technique en anglais

---

## Structure des fichiers

```
vulnwatch/
├── SKILL.md                              ← Routeur principal
├── README.md
└── references/
    ├── analyst-playbook.md               ← Méthode d'analyse, modes complémentaires, règles transverses
    ├── sector-profiles.md                ← Profils sectoriels paramétrables (generic, retail…)
    ├── stack-template.yaml               ← Modèle de fichier de stack optionnel
    ├── orchestration/
    │   ├── README.md                     ← Vue d'ensemble des workflows v3
    │   ├── veille.workflow.v3.md         ← Workflow /veille
    │   ├── radar.workflow.v3.md          ← Workflow /radar
    │   ├── scoring.md                    ← Score RBVM et hiérarchie CVSS (A5, B3)
    │   ├── detection.md                  ← Recherche de règles de détection (B2)
    │   └── stack-mapping.md              ← Croisement avec la stack (B1)
    └── templates/
        ├── vulnwatch_bulletin.md         ← Template du bulletin
        └── threat_radar.md               ← Template du radar
```
