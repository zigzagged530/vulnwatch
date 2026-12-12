---
name: orchestration-readme
description: Vue d'ensemble des workflows VulnWatch v3 et des modules de calcul
---

# Orchestration VulnWatch v3

VulnWatch v3 fonctionne en **implémentation directe** : l'agent enchaîne lui-même les étapes, avec deux outils seulement.

| Outil | Rôle |
|---|---|
| `webSearch` | Collecte : NVD, CISA KEV, FIRST EPSS, avis éditeurs, dépôts de règles de détection |
| `run_typescript` | Calculs déterministes, sans réseau ni dépendance : validation, hiérarchie CVSS, score RBVM, croisement stack, classement, tableaux |

La rédaction (résumé, focus secteur, recommandations) reste faite par l'agent à partir des templates.

---

## Fichiers

| Fichier | Contenu | Repère |
|---|---|---|
| `veille.workflow.v3.md` | Workflow `/veille` : collecte, traitement, bulletin | |
| `radar.workflow.v3.md` | Workflow `/radar` : candidates, scoring, Top 10, radar | |
| `scoring.md` | Score RBVM, hiérarchie CVSS, validation des enregistrements | A3, A5, B3 |
| `stack-mapping.md` | Croisement avec le fichier de stack optionnel | B1 |
| `detection.md` | Recherche et qualification des règles Sigma, YARA, SPL, SOAR | B2 |

Repères : A3 validation des données, A4 gestion des erreurs (décrite dans chaque workflow), A5 score RBVM, B1 croisement stack, B2 règles de détection, B3 hiérarchie CVSS.

---

## Vue d'ensemble

```mermaid
flowchart LR
    subgraph Collecte["Collecte (webSearch)"]
        N[NVD] --- K[CISA KEV] --- E[FIRST EPSS] --- V[Avis éditeurs]
    end
    subgraph Calcul["Traitement (run_typescript)"]
        S1[Validation A3] --> S2[Hiérarchie CVSS B3] --> S3[Croisement stack B1] --> S4[Score RBVM A5]
    end
    Collecte --> Calcul
    Calcul --> R{Commande}
    R -->|/veille| B[Bulletin]
    R -->|/radar| T[Top 10 + radar]
    D["Règles de détection B2 (webSearch)"] --> B
    D --> T
```

---

## Contrat de données

Les deux workflows partagent le même enregistrement de CVE, défini dans `scoring.md` (`CveRecord`) :

```json
{
  "id": "CVE-2021-44228",
  "description": "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and other JNDI endpoints.",
  "cwe": ["CWE-917"],
  "cvss": {
    "vendor":  { "base": 10.0, "version": "3.1", "source": "Apache", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" },
    "nvd_v31": { "base": 10.0, "version": "3.1", "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" }
  },
  "epss": { "probability": 0.99999, "percentile": 1.0, "date": "2026-12-12" },
  "kev": { "in_catalog": true, "date_added": "2021-12-10" },
  "exploitation": "ACTIVE"
}
```

Un champ introuvable est omis, jamais deviné. `validateCveRecord` liste les manques, que le livrable affiche en `UNVERIFIED`.

---

## Exécution des modules

`run_typescript` exécute un script unique par commande :
1. les fonctions de `scoring.md`, `stack-mapping.md` et `detection.md`, collées telles quelles ;
2. la fonction du workflow (`processVeille` ou `processRadar`) ;
3. un appel final avec le JSON d'entrée assemblé par l'agent, dont le résultat est affiché en JSON.

Les modules n'ont aucun accès réseau ni fichier : toutes les données arrivent dans le JSON d'entrée.

---

## Bonnes pratiques

1. Toujours dater la collecte : EPSS et KEV évoluent quotidiennement.
2. Citer au moins une source primaire (NVD ou éditeur) par CVE.
3. Préférer un champ `UNVERIFIED` visible à une estimation silencieuse.
4. Garder le fichier de stack à jour et sans donnée nominative.
5. Relire toute règle de détection avant de la recommander au déploiement.
