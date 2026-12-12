---
name: radar-workflow-v3
description: Workflow /radar v3, implémentation directe webSearch + run_typescript
---

# Workflow `/radar` v3

Produit le **Top 10 des CVE à traiter** sur une période (`/radar` = 7 jours, `/radar 30d` = 30 jours).
Implémentation directe : collecte avec `webSearch`, calculs avec `run_typescript`. Aucun autre skill n'est appelé.

```mermaid
flowchart TD
    A["/radar période"] --> B["1. Collecte des candidates (webSearch)"]
    B --> C["2. Enrichissement : CVSS, EPSS, KEV (webSearch)"]
    C --> D["3. Validation et scoring RBVM (run_typescript)"]
    D --> E["4. Tri et sélection du Top 10 (run_typescript)"]
    E --> F["5. Règles de détection pour le Top 10 (webSearch)"]
    F --> G["6. Rédaction du radar (template)"]
    B -->|"source indisponible"| R["Retry x3 puis source de repli"]
    R --> C
```

---

## Étape 0 — Paramètres

| Paramètre | Format | Défaut |
|---|---|---|
| Période | `<n>d` (1 à 90) | `7d` |
| Profil sectoriel | `id` de `../sector-profiles.md` | `generic` |
| Stack | fichier `../stack-template.yaml` | aucune |

Une période invalide est refusée avec le format attendu. Le seuil d'entrée dans le radar est un CVSS retenu ≥ 7.0, ou toute CVE ajoutée au catalogue KEV sur la période quel que soit son score.

---

## Étape 1 — Collecte des CVE candidates (webSearch)

Trois flux, interrogés successivement. Objectif : **30 à 50 candidates** avant scoring.

| Flux | Requêtes | Source attendue |
|---|---|---|
| Ajouts au catalogue KEV sur la période | `CISA adds known exploited vulnerabilities catalog <mois> <année>` | https://www.cisa.gov/known-exploited-vulnerabilities-catalog, alertes CISA |
| CVE critiques récentes | `critical vulnerability CVE <mois> <année>`, `<éditeurs majeurs> security advisory <mois> <année>` | NVD, avis éditeurs, CERT nationaux |
| CVE en forte progression EPSS | `EPSS score increase CVE <mois> <année>` | https://www.first.org/epss/ |

Garder pour chaque candidate : identifiant, produit, date de publication ou d'ajout KEV, URL de la source. Dédoublonner par identifiant.

### Gestion des erreurs (A4)

- Trois tentatives par flux, en reformulant (mois en toutes lettres, nom de l'éditeur, terme « zero-day »).
- Flux en échec après trois tentatives : le radar l'indique dans « Sources » (`CISA KEV feed: unavailable at collection time`).
- **Pas de liste par défaut** : le radar ne contient que des CVE réellement collectées. S'il y a moins de 10 CVE qualifiées, le radar en présente moins et l'écrit dans l'executive summary.

---

## Étape 2 — Enrichissement (webSearch)

Pour chaque candidate, collecter les mêmes champs que `/veille` (voir `veille.workflow.v3.md`, étape 1b) : scores CVSS par source, CWE, EPSS et percentile, statut KEV et date d'ajout, statut d'exploitation, composants affectés (CPE) si un fichier de stack est fourni.

Pour limiter le volume, l'enrichissement se fait en deux passes :
1. **Passe rapide** sur toutes les candidates : CVSS, KEV, EPSS.
2. **Passe complète** (exploitation, composants, impact par domaine) sur les 15 meilleures après un premier scoring sans bonus de contexte.

---

## Étape 3 — Validation et scoring (run_typescript)

Le module reprend, sans modification, les fonctions de `scoring.md`, `stack-mapping.md` et `detection.md`, collées en tête du script.

### Entrée

```typescript
interface RadarInput {
  period: string;                       // "7d"
  date_start: string;                   // AAAA-MM-JJ
  date_end: string;
  sector: { id: string; domains: string[] };
  candidates: (CveRecord & { product?: string; components?: AffectedComponent[] })[];
  stack: StackTool[] | null;
}
```

### Module

```typescript
// [Coller ici les fonctions de scoring.md, stack-mapping.md et detection.md]

interface RadarEntry {
  rank: number;
  id: string;
  product: string;
  cvss: PreferredCvss;
  epss: number | null;
  kev: boolean;
  contextLevel: ImpactLevel;
  topDomain: string | null;
  rbvm: RbvmScore;
  urgency: "IMMEDIATE" | "HIGH" | "MEDIUM" | "LOW" | "MONITOR";
  issues: string[];
}

function urgencyOf(rbvm: number, kev: boolean): RadarEntry["urgency"] {
  if (rbvm >= 11) return "IMMEDIATE";
  if (rbvm >= 9 || kev) return "HIGH";
  if (rbvm >= 7) return "MEDIUM";
  if (rbvm >= 5) return "LOW";
  return "MONITOR";
}

function processRadar(input: RadarInput) {
  const seen = new Set<string>();
  const scored = input.candidates
    .filter((c) => (seen.has(c.id) ? false : (seen.add(c.id), true)))
    .map((c) => {
      const issues = validateCveRecord(c);
      const cvss = getPreferredCVSS(c.cvss);
      const stack = mapStackImpact(c.components ?? [], input.stack);
      const domains = { ...(c.domains ?? {}) };
      for (const imp of stack.impacts.filter((i) => i.status === "VULNERABLE")) {
        for (const d of imp.domains) {
          domains[d] = domains[d]?.status === "IMPACTED" ? domains[d]
            : { status: "IMPACTED", level: imp.exposure === "internet" ? "HIGH" : "MEDIUM", detail: `${imp.tool} vulnerable` };
        }
      }
      const contextLevel = evaluateContextImpact(domains);
      const topDomain = Object.entries(domains)
        .filter(([, v]) => v.status === "IMPACTED" && v.level === contextLevel)
        .map(([k]) => k)[0] ?? null;
      const kev = c.kev?.in_catalog ?? false;
      const rbvm = calculateRBVMScore(cvss.score, c.epss?.probability ?? 0, kev, contextLevel);
      return { c, cvss, kev, contextLevel, topDomain, rbvm, issues };
    })
    .filter((x) => x.cvss.score >= 7.0 || x.kev);

  scored.sort((a, b) =>
    b.rbvm.final - a.rbvm.final ||
    Number(b.kev) - Number(a.kev) ||
    (b.c.epss?.probability ?? 0) - (a.c.epss?.probability ?? 0)
  );

  const top: RadarEntry[] = scored.slice(0, 10).map((x, i) => ({
    rank: i + 1,
    id: x.c.id,
    product: x.c.product ?? "UNVERIFIED",
    cvss: x.cvss,
    epss: x.c.epss?.probability ?? null,
    kev: x.kev,
    contextLevel: x.contextLevel,
    topDomain: x.topDomain,
    rbvm: x.rbvm,
    urgency: urgencyOf(x.rbvm.final, x.kev),
    issues: x.issues,
  }));

  const avg = (xs: number[]) => (xs.length ? Math.round((xs.reduce((s, v) => s + v, 0) / xs.length) * 100) / 100 : 0);
  return {
    period: input.period,
    date_start: input.date_start,
    date_end: input.date_end,
    complete: top.length === 10,
    top,
    stats: {
      candidates: input.candidates.length,
      qualified: scored.length,
      kev_count: scored.filter((x) => x.kev).length,
      avg_cvss: avg(scored.map((x) => x.cvss.score)),
      avg_epss_pct: avg(scored.map((x) => (x.c.epss?.probability ?? 0) * 100)),
    },
    table: renderTop10Table(top),
  };
}

function renderTop10Table(top: RadarEntry[]): string {
  const pct = (p: number | null) => (p === null ? "UNVERIFIED" : `${(p * 100).toFixed(1)}%`);
  const rows = top.map((e) =>
    `| ${e.rank} | ${e.id} | ${e.product} | ${e.cvss.score.toFixed(1)} (v${e.cvss.version}) | ${pct(e.epss)} | ${e.kev ? "Y" : "N"} | ` +
    `${e.topDomain ? `${e.topDomain}:${e.contextLevel}` : "none"} | ${e.rbvm.final.toFixed(2)} | ${e.urgency} |`
  );
  return [
    "| # | CVE | Product | CVSS | EPSS | KEV | Business impact | RBVM | Urgency |",
    "|---|---|---|---|---|---|---|---|---|",
    ...rows,
  ].join("\n");
}
```

### Sortie

`table` est inséré tel quel dans la section Top 10 du template. `stats` alimente la section Tendances. `complete: false` déclenche la mention « fewer than 10 qualified CVEs this period » dans l'executive summary.

---

## Étape 4 — Règles de détection (webSearch)

Pour chacune des CVE du Top 10, appliquer `detection.md` (collecte puis qualification). Le radar n'affiche que le statut synthétique par CVE (`Sigma ✓ / YARA – / SPL ✓`) ; le détail reste disponible via `/veille <CVE>`.

---

## Étape 5 — Rédaction du radar

1. Remplir `templates/threat_radar.md` : en-tête, tableau, tendances, statistiques.
2. Rédiger : executive summary (3-4 lignes), focus secteur (2-3 paragraphes reliant les CVE du Top 10 aux domaines du profil), actions priorisées.
3. Contrôles avant livraison :
   - classement strictement décroissant par score RBVM ;
   - chaque CVE du Top 10 a au moins une source primaire citée ;
   - les valeurs `UNVERIFIED` sont visibles, jamais remplacées par une estimation silencieuse ;
   - date de collecte EPSS indiquée ;
   - aucune donnée opérationnelle réelle.

---

## Critères de validation du livrable

| Contrôle | Attendu |
|---|---|
| Titre et période | présents |
| Tableau Top 10 | 10 lignes, ou moins avec mention explicite |
| Colonnes CVSS, EPSS, KEV, RBVM | renseignées ou `UNVERIFIED` |
| Executive summary | présent |
| Focus secteur | présent, profil sectoriel nommé |
| Actions | priorisées, avec échéance |
| Sources | au moins NVD, CISA KEV et FIRST EPSS |
| Tags | présents |
