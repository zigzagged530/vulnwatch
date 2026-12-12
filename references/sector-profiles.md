# Profils sectoriels

Le secteur est un paramètre du skill. Un profil définit :
- les **domaines métier** sur lesquels l'impact d'une CVE est évalué ;
- les **référentiels de conformité** à citer dans les recommandations ;
- des **exemples d'actifs** pour aider l'analyste à relier une CVE au métier.

L'impact le plus élevé constaté sur les domaines du profil fixe le `Bonus_contexte` du score RBVM (voir `orchestration/scoring.md`).

Sans indication de l'utilisateur, le skill applique le profil `generic`. L'utilisateur peut aussi décrire son propre profil dans la conversation ou dans le bloc `sector` de son fichier de stack (voir `stack-template.yaml`).

---

## Format d'un profil

```yaml
sector:
  id: generic
  label: "Generic organisation"
  compliance: ["ISO/IEC 27001", "NIS2"]
  domains:
    - id: business_apps
      label: "Business-critical applications"
      examples: ["ERP", "CRM", "customer-facing web apps"]
```

Niveaux d'impact par domaine : `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `NONE`.
Statuts par domaine : `IMPACTED`, `NOT_IMPACTED`, `UNKNOWN`.

---

## Profil `generic` (par défaut)

| Domaine (`id`) | Libellé | Exemples d'actifs |
|---|---|---|
| `business_apps` | Business-critical applications | ERP, CRM, applications web exposées |
| `payment_finance` | Payment and finance | Paiement, facturation, données bancaires |
| `ot_iot` | OT / IoT | Équipements connectés, systèmes industriels |
| `supply_chain` | Supply chain | Éditeurs, prestataires, dépendances open source |
| `cloud_identity` | Cloud and identity | IaaS, SaaS, annuaire, SSO |

Conformité : ISO/IEC 27001, NIS2, RGPD.

---

## Profil `retail` (exemple d'illustration fictif)

Profil d'une chaîne de magasins fictive, « Exemplia Stores », utilisé dans les exemples du dépôt.

| Domaine (`id`) | Libellé | Exemples d'actifs |
|---|---|---|
| `pos` | Point of sale | Terminaux de paiement, logiciel de caisse |
| `payment_pci` | Payment (PCI DSS) | Flux de transactions, données de carte, chiffrement P2PE |
| `store_iot` | Store devices / IoT | Équipements connectés en magasin, affichage dynamique |
| `supply_chain` | Supply chain | Logistique, fournisseurs, dépendances logicielles |
| `cloud_identity` | Cloud and identity | E-commerce, SaaS, annuaire, SSO |

Conformité : PCI DSS v4.0, NIS2, RGPD.

---

## Autres profils possibles

| `id` | Domaines suggérés | Conformité |
|---|---|---|
| `healthcare` | Dossier patient, dispositifs médicaux, imagerie, laboratoires, cloud et identité | HDS, RGPD, NIS2 |
| `manufacturing` | Lignes de production (OT/ICS), MES, PLM, supply chain, cloud et identité | IEC 62443, NIS2 |
| `finance` | Cœur bancaire, paiement, trading, canaux clients, cloud et identité | DORA, PCI DSS, NIS2 |

Ces profils sont des points de départ. L'analyste adapte les domaines à son organisation.
