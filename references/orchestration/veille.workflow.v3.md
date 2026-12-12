---
name: veille-workflow-v3
description: Workflow /veille v3, implémentation directe webSearch + run_typescript
---

# Workflow `/veille` v3

Produit un bulletin complet sur **une CVE** (`/veille CVE-2021-44228`) ou sur **une technologie** (`/veille Log4j`).
Implémentation directe : l'agent collecte avec `webSearch`, puis passe les données à `run_typescript` pour les calculs. Aucun autre skill n'est appelé.

```mermaid
flowchart LR
    A["/veille entité"] --> B{CVE ou techno ?}
    B -->|CVE| C["webSearch : NVD, avis éditeur"]
    B -->|Techno| T["webSearch : CVE récentes de la techno"] --> C
    C --> D["webSearch : CISA KEV, EPSS"]
    D --> E["webSearch : règles de détection"]
    E --> F["run_typescript : validation, CVSS, RBVM, stack"]
    F --> G["Bulletin (template)"]
```

---

## Étape 0 — Analyse de l'entité

| Entrée | Détection | Suite |
|---|---|---|
| `CVE-AAAA-NNNN` | regex `^CVE-\d{4}-\d{4,}$` | une CVE |
| Nom de technologie | tout autre texte | recherche des CVE de la techno |
| Vide | | demander une CVE ou une technologie |

Contexte : profil sectoriel (`generic` par défaut) et fichier de stack s'il a été fourni.

---

## Étape 1 — Collecte (webSearch)

### 1a. Technologie : identifier les CVE à couvrir

Requêtes : `<techno> CVE site:nvd.nist.gov`, `<techno> security advisory <année en cours>`, `<techno> site:cisa.gov known exploited`.
Retenir au plus **5 CVE** : d'abord celles du catalogue KEV, puis les plus récentes de sévérité HIGH ou CRITICAL. Le bulletin détaille la plus prioritaire (score RBVM) et résume les autres dans un tableau.

### 1b. Pour chaque CVE

| Donnée | Requête principale | Source attendue |
|---|---|---|
| Description, CWE, CVSS NVD, CPE | `<CVE_ID> site:nvd.nist.gov` | https://nvd.nist.gov/vuln/detail/<CVE_ID> |
| Avis éditeur et score éditeur | `<CVE_ID> <éditeur> security advisory` | site de l'éditeur |
| Statut KEV et date d'ajout | `<CVE_ID> site:cisa.gov known exploited vulnerabilities` | https://www.cisa.gov/known-exploited-vulnerabilities-catalog |
| EPSS (probabilité, percentile) | `<CVE_ID> EPSS score` | https://api.first.org/data/v1/epss?cve=<CVE_ID> |
| Exploitation, PoC, acteurs | `<CVE_ID> exploited in the wild`, `<CVE_ID> proof of concept` | CERT, éditeurs CTI, avis gouvernementaux |

### Gestion des erreurs (A4)

- Trois tentatives par donnée, en reformulant la requête (identifiant seul, identifiant + nom du produit, identifiant + source).
- Sources de repli pour la description et les scores : avis éditeur, puis https://www.cve.org/CVERecord?id=<CVE_ID>, puis https://app.opencve.io/cve/<CVE_ID>.
- Donnée toujours introuvable : champ absent du JSON, marqué `UNVERIFIED` dans le bulletin. Jamais de valeur supposée.

---

## Étape 2 — Règles de détection (webSearch)

Appliquer `detection.md` section 1 pour chaque CVE détaillée. Les résultats bruts sont passés tels quels à l'étape 3, qui les qualifie.

---

## Étape 3 — Traitement (run_typescript)

L'agent assemble un JSON d'entrée puis exécute le module ci-dessous. Le module reprend, sans modification, les fonctions de `scoring.md` (`getPreferredCVSS`, `calculateRBVMScore`, `evaluateContextImpact`, `validateCveRecord`), de `stack-mapping.md` (`mapStackImpact`) et de `detection.md` (`normalizeHits`, `qualifyRuleHits`), collées en tête du script.

### Entrée

```typescript
interface VeilleInput {
  entity: string;                         // "CVE-2021-44228" ou "Log4j"
  sector: { id: string; domains: string[] };
  records: (CveRecord & {
    components?: AffectedComponent[];     // pour le croisement B1
    rule_hits?: Partial<Record<RuleType, unknown>>;  // résultats bruts webSearch
  })[];
  stack: StackTool[] | null;              // null si aucun fichier fourni
}
```

### Module

```typescript
// [Coller ici les fonctions de scoring.md, stack-mapping.md et detection.md]

function processVeille(input: VeilleInput) {
  const results = input.records.map((r) => {
    const issues = validateCveRecord(r);
    const cvss = getPreferredCVSS(r.cvss);
    const stack = mapStackImpact(r.components ?? [], input.stack);

    // Le croisement stack peut relever le niveau d'un domaine (voir stack-mapping.md §4)
    const domains = { ...(r.domains ?? {}) };
    for (const imp of stack.impacts.filter((i) => i.status === "VULNERABLE")) {
      for (const d of imp.domains) {
        const exploited = r.exploitation === "ACTIVE" || r.exploitation === "POC";
        const level: ImpactLevel =
          imp.exposure === "internet" ? (exploited ? "CRITICAL" : "HIGH")
          : imp.exposure === "internal" ? (r.exploitation === "ACTIVE" ? "HIGH" : "MEDIUM")
          : "LOW";
        const current = domains[d];
        const rank = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
        if (!current || rank.indexOf(level) > rank.indexOf(current.level)) {
          domains[d] = { status: "IMPACTED", level, detail: `${imp.tool} ${imp.deployed_version} is vulnerable` };
        }
      }
    }

    const contextLevel = evaluateContextImpact(domains);
    const rbvm = calculateRBVMScore(cvss.score, r.epss?.probability ?? 0, r.kev?.in_catalog ?? false, contextLevel);

    const detection = Object.fromEntries(
      (["sigma", "yara", "spl", "soar"] as RuleType[]).map((t) => [
        t, qualifyRuleHits(r.id, t, normalizeHits(r.rule_hits?.[t])),
      ])
    );

    return { id: r.id, cvss, rbvm, contextLevel, domains, stack, detection, issues };
  });

  results.sort((a, b) => b.rbvm.final - a.rbvm.final);
  return { entity: input.entity, primary: results[0] ?? null, others: results.slice(1) };
}
```

### Sortie

`primary` alimente le bulletin détaillé ; `others` alimente le tableau « Related CVEs » (cas d'une technologie). `issues` liste les champs à marquer `UNVERIFIED`.

---

## Étape 4 — Rédaction du bulletin

1. Remplir `templates/vulnwatch_bulletin.md` avec les valeurs calculées.
2. Rédiger : résumé (2-3 phrases), impact par domaine du profil sectoriel, recommandations priorisées.
3. Priorité de traitement : P1 si RBVM ≥ 11, P2 si RBVM ≥ 9, P3 si RBVM ≥ 7, P4 sinon. Une CVE du catalogue KEV est au minimum P2. Ces seuils sont des valeurs par défaut, à ajuster selon l'appétence au risque de l'organisation.
4. Contrôles avant livraison :
   - aucun placeholder `[ … ]` restant ;
   - au moins trois sources distinctes citées, dont une source primaire (NVD ou éditeur) ;
   - date de collecte EPSS indiquée ;
   - aucune donnée opérationnelle réelle (section Confidentialité de `SKILL.md`).

---

## Exemple : `/veille CVE-2021-44228` (Log4Shell), profil `retail`, stack d'exemple

| Étape | Résultat |
|---|---|
| Collecte | NVD : CVSS v3.1 10.0, CWE-917 / CWE-502 / CWE-20 · Apache : 10.0 · KEV : oui (ajout 2021-12-10) · EPSS : 0.99999 (percentile 1.0, collecte 2026-12-12) |
| Détection | Sigma : AVAILABLE · YARA : COMMUNITY ou AVAILABLE selon les résultats · SPL : AVAILABLE |
| Stack | Log4j 2.17.1 déployé : NOT_AFFECTED |
| Contexte | `cloud_identity` : HIGH (applications Java exposées à vérifier hors fichier de stack) |
| RBVM | 10.0 + 0.10 + 2.0 + 1.0 = **13.10** → **P1** |

Le bulletin complet correspondant est montré dans le `README.md` du dépôt.
