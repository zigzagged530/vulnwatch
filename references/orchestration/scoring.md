---
name: scoring
description: Score RBVM et hiérarchie des sources CVSS (A5, B3)
---

# Score RBVM et hiérarchie CVSS

Ce fichier définit le calcul exécuté par `run_typescript` à l'étape 3 des workflows `/veille` et `/radar`.
Le code est autonome (TypeScript sans dépendance) et ne fait aucun appel réseau : il reçoit des données déjà collectées par `webSearch`.

---

## 1. Score RBVM (A5)

### Formule

```
Score final = CVSS_base + (EPSS × 0.1) + Bonus_KEV + Bonus_contexte
```

| Terme | Valeur |
|---|---|
| `CVSS_base` | Score retenu par la hiérarchie B3 (0-10) |
| `EPSS` | Probabilité d'exploitation à 30 jours (0-1), pondérée par 0.1 |
| `Bonus_KEV` | +2.0 si la CVE figure au catalogue CISA KEV |
| `Bonus_contexte` | +1.5 CRITICAL, +1.0 HIGH, +0.5 MEDIUM, +0.25 LOW, 0 sinon |

Le `Bonus_contexte` traduit l'impact le plus élevé sur les domaines métier du profil sectoriel choisi (voir `../sector-profiles.md`).

### Implémentation

```typescript
type ImpactLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE";

interface RbvmScore {
  final: number;
  cvss_base: number;
  epss_bonus: number;
  kev_bonus: number;
  context_bonus: number;
}

const CONTEXT_BONUS: Record<ImpactLevel, number> = {
  CRITICAL: 1.5,
  HIGH: 1.0,
  MEDIUM: 0.5,
  LOW: 0.25,
  NONE: 0,
};

function calculateRBVMScore(
  cvssBase: number,
  epssProbability: number,
  isKEV: boolean,
  contextLevel: ImpactLevel = "NONE"
): RbvmScore {
  const epss = Math.min(Math.max(epssProbability || 0, 0), 1);
  const epssBonus = epss * 0.1;
  const kevBonus = isKEV ? 2.0 : 0;
  const contextBonus = CONTEXT_BONUS[contextLevel] ?? 0;
  const round = (n: number) => Math.round(n * 100) / 100;
  return {
    final: round(cvssBase + epssBonus + kevBonus + contextBonus),
    cvss_base: cvssBase,
    epss_bonus: round(epssBonus),
    kev_bonus: kevBonus,
    context_bonus: contextBonus,
  };
}
```

### Exemple

```typescript
calculateRBVMScore(10.0, 0.99999, true, "HIGH");
// { final: 13.1, cvss_base: 10, epss_bonus: 0.1, kev_bonus: 2, context_bonus: 1 }
```

---

## 2. Hiérarchie des sources CVSS (B3)

### Ordre de priorité

1. **Score de l'éditeur** (avis de sécurité officiel du produit)
2. **NVD CVSS v4.0**
3. **NVD CVSS v3.1**
4. **CNA** (CVE Numbering Authority)
5. **Estimation** argumentée par l'analyste, marquée `ESTIMATED`

### Implémentation

```typescript
interface CvssEntry {
  base: number;
  vector?: string;
  version?: "4.0" | "3.1" | "3.0" | "2.0";
  source?: string;
}

interface CvssInput {
  vendor?: CvssEntry;
  nvd_v40?: CvssEntry;
  nvd_v31?: CvssEntry;
  cna?: CvssEntry;
  estimate?: CvssEntry;
}

interface PreferredCvss {
  score: number;
  version: string;
  vector: string;
  source: string;
  severity: ImpactLevel;
}

function mapCVSSToSeverity(score: number): ImpactLevel {
  if (score >= 9.0) return "CRITICAL";
  if (score >= 7.0) return "HIGH";
  if (score >= 4.0) return "MEDIUM";
  if (score > 0) return "LOW";
  return "NONE";
}

function getPreferredCVSS(c: CvssInput): PreferredCvss {
  const order: [keyof CvssInput, string][] = [
    ["vendor", "Vendor"],
    ["nvd_v40", "NVD (v4.0)"],
    ["nvd_v31", "NVD (v3.1)"],
    ["cna", "CNA"],
    ["estimate", "ESTIMATED"],
  ];
  for (const [key, label] of order) {
    const e = c[key];
    if (e && typeof e.base === "number" && e.base > 0) {
      return {
        score: e.base,
        version: e.version ?? "unknown",
        vector: e.vector ?? "unknown",
        source: e.source ? `${label}: ${e.source}` : label,
        severity: mapCVSSToSeverity(e.base),
      };
    }
  }
  return { score: 0, version: "n/a", vector: "n/a", source: "UNVERIFIED", severity: "NONE" };
}
```

### Exemple : Log4Shell

```typescript
getPreferredCVSS({
  vendor: { base: 10.0, version: "3.1", source: "Apache",
            vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" },
  nvd_v31: { base: 10.0, version: "3.1",
             vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" },
});
// { score: 10, version: "3.1", vector: "CVSS:3.1/AV:N/...", source: "Vendor: Apache", severity: "CRITICAL" }
```

Une CVE ancienne n'a souvent pas de score CVSS v4.0 : la hiérarchie retient alors la meilleure source v3.1 disponible, et le bulletin indique la version utilisée.

---

## 3. Impact métier et bonus de contexte

L'agent évalue chaque domaine du profil sectoriel (statut, niveau, justification), à partir de la nature de la vulnérabilité et, si un fichier de stack est fourni, du croisement B1 (voir `stack-mapping.md`). Le niveau global est le plus élevé des domaines `IMPACTED`.

```typescript
interface DomainImpact {
  status: "IMPACTED" | "NOT_IMPACTED" | "UNKNOWN";
  level: ImpactLevel;
  detail: string;
}

function evaluateContextImpact(domains: Record<string, DomainImpact>): ImpactLevel {
  const rank: ImpactLevel[] = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"];
  let best: ImpactLevel = "NONE";
  for (const d of Object.values(domains)) {
    if (d.status !== "IMPACTED") continue;
    const lvl = d.level === "NONE" ? "LOW" : d.level;   // un domaine impacté vaut au moins LOW
    if (rank.indexOf(lvl) > rank.indexOf(best)) best = lvl;
  }
  return best;
}
```

---

## 4. Validation des données avant scoring (A3)

Avant tout calcul, chaque enregistrement est contrôlé. Un champ manquant n'arrête pas le traitement : il est signalé et le livrable affiche `UNVERIFIED`.

```typescript
interface CveRecord {
  id: string;
  description?: string;
  cwe?: string[];
  cvss: CvssInput;
  epss?: { probability: number; percentile: number; date?: string };
  kev?: { in_catalog: boolean; date_added?: string };
  exploitation?: "ACTIVE" | "POC" | "THEORETICAL" | "NONE";
  domains?: Record<string, DomainImpact>;
}

function validateCveRecord(r: CveRecord): string[] {
  const issues: string[] = [];
  if (!/^CVE-\d{4}-\d{4,}$/.test(r.id)) issues.push(`invalid CVE id: ${r.id}`);
  if (!r.description) issues.push("description missing");
  if (getPreferredCVSS(r.cvss).source === "UNVERIFIED") issues.push("no CVSS source");
  if (!r.epss) issues.push("EPSS missing");
  else if (r.epss.probability < 0 || r.epss.probability > 1) issues.push("EPSS out of range");
  if (!r.kev) issues.push("KEV status unknown");
  return issues;
}
```

---

## 5. Exemple complet

```typescript
const record: CveRecord = {
  id: "CVE-2021-44228",
  description: "Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP and other JNDI endpoints.",
  cwe: ["CWE-917", "CWE-502", "CWE-20"],
  cvss: {
    vendor: { base: 10.0, version: "3.1", source: "Apache",
              vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" },
  },
  epss: { probability: 0.99999, percentile: 1.0 },
  kev: { in_catalog: true, date_added: "2021-12-10" },
  exploitation: "ACTIVE",
  domains: {
    cloud_identity: { status: "IMPACTED", level: "HIGH", detail: "Internet-facing Java apps embed Log4j" },
    pos:            { status: "UNKNOWN",  level: "NONE", detail: "POS software dependencies to be checked" },
  },
};

const cvss = getPreferredCVSS(record.cvss);
const level = evaluateContextImpact(record.domains ?? {});
const rbvm = calculateRBVMScore(cvss.score, record.epss?.probability ?? 0, record.kev?.in_catalog ?? false, level);
// rbvm = { final: 13.1, cvss_base: 10, epss_bonus: 0.1, kev_bonus: 2, context_bonus: 1 }
```

Les valeurs EPSS évoluent chaque jour : elles doivent être collectées au moment de l'analyse et datées dans le livrable.
