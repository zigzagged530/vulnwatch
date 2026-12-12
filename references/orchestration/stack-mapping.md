---
name: stack-mapping
description: Croisement des composants vulnérables avec un fichier de stack optionnel (B1)
---

# Croisement avec la stack (B1)

Le croisement répond à la question « cette CVE touche-t-elle nos outils, et dans quelle version ? ».
Il repose sur un fichier de stack **optionnel**, fourni par l'utilisateur au format `references/stack-template.yaml`.

- **Fichier fourni** : l'agent le lit, le convertit en JSON et le passe à `run_typescript` avec les composants affectés de la CVE.
- **Pas de fichier** : l'étape est sautée et le livrable affiche `Stack impact: Not assessed (no stack file provided)`.

Le code ci-dessous est autonome (TypeScript sans dépendance) et ne fait aucun appel réseau.

---

## 1. Données d'entrée

### Composants affectés (issus de la fiche NVD, configurations CPE)

```typescript
interface VersionRange {
  startIncluding?: string;
  startExcluding?: string;
  endIncluding?: string;
  endExcluding?: string;
  exact?: string;            // CPE avec une version précise
}

interface AffectedComponent {
  vendor: string;            // ex. "apache"
  product: string;           // ex. "log4j"
  ranges: VersionRange[];
  fixedVersions?: string[];  // versions corrigées citées par l'éditeur
}
```

### Outils de la stack (fichier YAML converti en JSON par l'agent)

```typescript
interface StackTool {
  id: string;
  display_name: string;
  vendor: string;
  product: string;
  aliases?: string[];
  version?: string;
  category: string;
  domains: string[];
  exposure?: "internet" | "internal" | "isolated";
}
```

---

## 2. Implémentation

```typescript
type StackStatus = "VULNERABLE" | "NOT_AFFECTED" | "INVESTIGATING";

interface StackImpact {
  tool: string;
  category: string;
  deployed_version: string;
  status: StackStatus;
  match: "cpe" | "alias";
  domains: string[];
  exposure: string;
  fixed_versions: string;
}

// --- Comparaison de versions -------------------------------------------
// Gère les formats courants : 2.17.1, 2.0-beta9, 3.1.0-rc2, 11.2.10-h6 (hotfix)
function versionTokens(v: string): number[] {
  return v.toLowerCase().split(/[.\-_+]/).filter(Boolean).map((t) => {
    if (/^\d+$/.test(t)) return parseInt(t, 10);
    const hotfix = t.match(/^h(\d+)$/);
    if (hotfix) return parseInt(hotfix[1], 10);
    const pre = t.match(/^(alpha|a|beta|b|rc|pre)(\d*)$/);
    if (pre) {
      const base = pre[1].startsWith("a") ? -3 : pre[1].startsWith("b") ? -2 : -1;
      return base + (pre[2] ? parseInt(pre[2], 10) / 1000 : 0);
    }
    return 0;
  });
}

function compareVersions(a: string, b: string): number {
  const x = versionTokens(a);
  const y = versionTokens(b);
  for (let i = 0; i < Math.max(x.length, y.length); i++) {
    const d = (x[i] ?? 0) - (y[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

function inRange(v: string, r: VersionRange): boolean {
  if (r.exact) return compareVersions(v, r.exact) === 0;
  if (r.startIncluding && compareVersions(v, r.startIncluding) < 0) return false;
  if (r.startExcluding && compareVersions(v, r.startExcluding) <= 0) return false;
  if (r.endIncluding && compareVersions(v, r.endIncluding) > 0) return false;
  if (r.endExcluding && compareVersions(v, r.endExcluding) >= 0) return false;
  return true;
}

// --- Correspondance outil / composant ----------------------------------
// Correspondance stricte vendor + product (CPE), sinon par alias exact.
// Pas de correspondance sur l'éditeur seul : elle produirait des faux positifs
// (deux produits différents d'un même éditeur).
function matchTool(c: AffectedComponent, t: StackTool): "cpe" | "alias" | null {
  const norm = (s: string) => s.toLowerCase().replace(/[\s_\-]+/g, "");
  if (norm(t.vendor) === norm(c.vendor) && norm(t.product) === norm(c.product)) return "cpe";
  const names = [t.display_name, ...(t.aliases ?? [])].map(norm);
  if (names.includes(norm(c.product))) return "alias";
  return null;
}

function determineStatus(c: AffectedComponent, t: StackTool): StackStatus {
  if (!t.version || c.ranges.length === 0) return "INVESTIGATING";
  return c.ranges.some((r) => inRange(t.version as string, r)) ? "VULNERABLE" : "NOT_AFFECTED";
}

// --- Fonction principale -------------------------------------------------
function mapStackImpact(
  components: AffectedComponent[],
  stack: StackTool[] | null
): { assessed: boolean; impacts: StackImpact[]; not_in_stack: string[] } {
  if (!stack || stack.length === 0) {
    return { assessed: false, impacts: [], not_in_stack: [] };
  }
  const impacts: StackImpact[] = [];
  const notInStack: string[] = [];

  for (const c of components) {
    let matched = false;
    for (const t of stack) {
      const m = matchTool(c, t);
      if (!m) continue;
      matched = true;
      impacts.push({
        tool: t.display_name,
        category: t.category,
        deployed_version: t.version ?? "unknown",
        status: determineStatus(c, t),
        match: m,
        domains: t.domains,
        exposure: t.exposure ?? "unknown",
        fixed_versions: (c.fixedVersions ?? []).join(", ") || "see vendor advisory",
      });
    }
    if (!matched) notInStack.push(`${c.vendor}:${c.product}`);
  }
  return { assessed: true, impacts, not_in_stack: notInStack };
}
```

---

## 3. Exemple : Log4Shell (CVE-2021-44228) sur la stack d'exemple

### Entrée

```json
{
  "components": [
    {
      "vendor": "apache",
      "product": "log4j",
      "ranges": [
        { "startIncluding": "2.0-beta9", "endExcluding": "2.3.1" },
        { "startIncluding": "2.4", "endExcluding": "2.12.2" },
        { "startIncluding": "2.13.0", "endExcluding": "2.15.0" }
      ],
      "fixedVersions": ["2.17.1", "2.12.4", "2.3.2"]
    }
  ]
}
```

La stack est celle de `references/stack-template.yaml` (outils fictifs).

### Résultat

```json
{
  "assessed": true,
  "impacts": [
    {
      "tool": "Apache Log4j (embedded in in-house apps)",
      "category": "Application library",
      "deployed_version": "2.17.1",
      "status": "NOT_AFFECTED",
      "match": "cpe",
      "domains": ["cloud_identity"],
      "exposure": "internet",
      "fixed_versions": "2.17.1, 2.12.4, 2.3.2"
    }
  ],
  "not_in_stack": []
}
```

Avec une version déployée `2.14.1`, le statut serait `VULNERABLE` et l'impact sur le domaine `cloud_identity` serait évalué `CRITICAL` (exposition internet), ce qui donne un bonus de contexte de +1.5.

---

## 4. Lien avec l'impact métier

Quand un outil est `VULNERABLE`, ses `domains` indiquent les domaines métier touchés. L'agent fixe le niveau d'impact de chaque domaine en tenant compte de l'exposition :

| Exposition de l'outil vulnérable | Niveau d'impact suggéré sur ses domaines |
|---|---|
| `internet` | CRITICAL si exploitation ACTIVE ou POC, sinon HIGH |
| `internal` | HIGH si exploitation ACTIVE, sinon MEDIUM |
| `isolated` | LOW |

L'analyste peut ajuster ce niveau en le justifiant dans le bulletin.

---

## 5. Cas particuliers

1. **Versions avec hotfix** (`11.2.10-h6`) : le suffixe `hN` est comparé comme un numéro supplémentaire.
2. **Produit connu sous plusieurs noms** : renseigner `aliases` dans le fichier de stack.
3. **Composant absent de la stack** : listé dans `not_in_stack`, sans conclusion d'impact.
4. **Version déployée inconnue** : statut `INVESTIGATING`, à confirmer par l'équipe propriétaire.
5. **Plusieurs outils correspondants** : tous sont listés.

---

## 6. Bonnes pratiques

1. Tenir le fichier de stack à jour à chaque montée de version significative.
2. Renseigner `vendor` et `product` tels qu'ils apparaissent dans les CPE de la NVD pour fiabiliser la correspondance.
3. Ne jamais y inscrire de noms d'hôtes, d'adresses IP ou de noms de personnes.
4. Vérifier manuellement les correspondances par alias, moins fiables que les correspondances CPE.
