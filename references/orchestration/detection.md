---
name: detection
description: Recherche de règles de détection publiques pour une CVE (B2)
---

# Recherche de règles de détection (B2)

Pour chaque CVE d'un bulletin (et pour chaque CVE du Top 10 du radar), le skill cherche des règles de détection publiques :

| Type | Usage | Dépôt de référence |
|---|---|---|
| Sigma | Règles SIEM génériques, converties vers la plupart des SIEM | https://github.com/SigmaHQ/sigma |
| YARA | Détection de fichiers et artefacts | https://github.com/Yara-Rules/rules, https://yaraify.abuse.ch |
| SPL | Recherches Splunk | https://research.splunk.com |
| Playbook SOAR | Réponse orchestrée (ex. Cortex XSOAR, Splunk SOAR) | Marketplace de l'éditeur SOAR |

Le skill **référence** des règles existantes. Il n'exécute rien et ne déploie rien : la mise en production reste une décision de l'équipe SOC.

---

## 1. Collecte (webSearch)

Pour chaque type, l'agent lance les requêtes ci-dessous, dans l'ordre, et s'arrête au premier résultat qualifié (section 2). Trois tentatives au maximum par type (A4).

| Type | Requêtes |
|---|---|
| Sigma | `"<CVE_ID>" site:github.com/SigmaHQ/sigma` · `"<CVE_ID>" sigma rule` |
| YARA | `"<CVE_ID>" site:github.com/Yara-Rules/rules` · `"<CVE_ID>" yara rule` |
| SPL | `"<CVE_ID>" site:research.splunk.com` · `"<CVE_ID>" splunk detection` |
| SOAR | `"<CVE_ID>" playbook <éditeur SOAR>` · `<produit vulnérable> vulnerability response playbook` |

---

## 2. Qualification des résultats (run_typescript)

Un résultat de recherche n'est pas une règle. Pour éviter les faux positifs, chaque résultat est qualifié :

- `AVAILABLE` : l'URL est sur un dépôt de référence **et** le titre, l'URL ou l'extrait mentionne l'identifiant exact de la CVE.
- `COMMUNITY` : la CVE est mentionnée, mais sur une source tierce (blog, dépôt personnel). À relire avant usage.
- `NOT_FOUND` : aucun résultat ne mentionne la CVE.

```typescript
interface SearchHit { title: string; url: string; snippet?: string }
type RuleStatus = "AVAILABLE" | "COMMUNITY" | "NOT_FOUND";
type RuleType = "sigma" | "yara" | "spl" | "soar";

const REFERENCE_HOSTS: Record<RuleType, RegExp[]> = {
  sigma: [/^https:\/\/github\.com\/SigmaHQ\/sigma\//i],
  yara:  [/^https:\/\/github\.com\/Yara-Rules\/rules\//i, /^https:\/\/yaraify\.abuse\.ch\//i],
  spl:   [/^https:\/\/research\.splunk\.com\//i, /^https:\/\/github\.com\/splunk\/security_content\//i],
  soar:  [/^https:\/\/(cortex\.marketplace\.pan\.dev|splunkbase\.splunk\.com)\//i],
};

function qualifyRuleHits(cveId: string, type: RuleType, hits: SearchHit[]): { status: RuleStatus; reference: string | null } {
  const id = cveId.toUpperCase();
  const mentions = (h: SearchHit) =>
    [h.title, h.url, h.snippet ?? ""].some((s) => s.toUpperCase().includes(id) || s.toUpperCase().includes(id.replace(/-/g, "_")));

  const relevant = hits.filter(mentions);
  const reference = relevant.find((h) => REFERENCE_HOSTS[type].some((re) => re.test(h.url)));
  if (reference) return { status: "AVAILABLE", reference: reference.url };
  if (relevant.length > 0) return { status: "COMMUNITY", reference: relevant[0].url };
  return { status: "NOT_FOUND", reference: null };
}

function normalizeHits(raw: unknown): SearchHit[] {
  // webSearch peut renvoyer un tableau ou un objet indexé : on ramène tout à un tableau.
  const list = Array.isArray(raw) ? raw : raw && typeof raw === "object" ? Object.values(raw as object) : [];
  return list
    .filter((h: any) => h && typeof h.url === "string")
    .map((h: any) => ({ title: String(h.title ?? ""), url: h.url, snippet: h.snippet ?? h.description ?? "" }));
}
```

---

## 3. Sortie

```json
{
  "detection": {
    "sigma": { "status": "AVAILABLE", "reference": "https://github.com/SigmaHQ/sigma/..." },
    "yara":  { "status": "COMMUNITY", "reference": "https://..." },
    "spl":   { "status": "AVAILABLE", "reference": "https://research.splunk.com/..." },
    "soar":  { "status": "NOT_FOUND", "reference": null }
  }
}
```

Dans le bulletin, une règle `COMMUNITY` est toujours accompagnée de la mention « to be reviewed before deployment ».

---

## 4. Exemples illustratifs : Log4Shell (CVE-2021-44228)

Les règles ci-dessous montrent la **forme** attendue d'une règle pour une exploitation connue : tentatives d'injection JNDI dans des requêtes HTTP. Elles sont volontairement simples et doivent être testées et adaptées avant tout usage. Pour la production, préférer les règles maintenues des dépôts de référence.

### Sigma

```yaml
title: Log4Shell JNDI Lookup Attempt in Web Request (illustrative)
id: 3f0c2a5e-8d1b-4c7a-9e2f-6b5d4a3c2e10
status: experimental
description: Detects JNDI lookup strings associated with CVE-2021-44228 exploitation attempts in web server logs.
references:
  - https://nvd.nist.gov/vuln/detail/CVE-2021-44228
  - https://logging.apache.org/log4j/2.x/security.html
author: VulnWatch (illustrative example)
date: 2026-12-12
tags:
  - attack.initial-access
  - attack.t1190
  - cve.2021-44228
logsource:
  category: webserver
detection:
  keywords:
    - '${jndi:ldap'
    - '${jndi:ldaps'
    - '${jndi:rmi'
    - '${jndi:dns'
  condition: keywords
falsepositives:
  - Vulnerability scanners and authorised penetration tests
level: high
```

### YARA

```yara
rule Log4Shell_JNDI_Payload_Illustrative
{
    meta:
        description = "Illustrative rule: JNDI lookup strings used in CVE-2021-44228 payloads"
        reference = "https://nvd.nist.gov/vuln/detail/CVE-2021-44228"
        cve = "CVE-2021-44228"
    strings:
        $a = "${jndi:ldap://" ascii wide nocase
        $b = "${jndi:rmi://" ascii wide nocase
        $c = "${jndi:dns://" ascii wide nocase
    condition:
        any of them
}
```

### SPL

```spl
index=<web_index> sourcetype=<web_sourcetype> ("${jndi:" OR "%24%7Bjndi:")
| stats count min(_time) as first_seen max(_time) as last_seen by src_ip, uri_path
| sort - count
```

Les attaquants ont rapidement utilisé des variantes obfusquées (`${${lower:j}ndi:…}`) : une détection par chaîne exacte ne suffit pas, d'où l'intérêt des règles maintenues par la communauté.

---

## 5. Bonnes pratiques

1. Relire et tester toute règle avant déploiement, sur des journaux historiques.
2. Adapter les noms de champs et d'index au SIEM de l'organisation.
3. Préférer les règles des dépôts de référence, versionnées et revues.
4. Documenter dans le bulletin la source et la date de chaque règle citée.
5. Ne jamais présenter une règle `COMMUNITY` comme validée.
