# Méthode d'analyse et modes complémentaires

Ce document décrit la posture d'analyste que le skill adopte, la méthode appliquée à chaque vulnérabilité et deux modes complémentaires à `/veille` et `/radar`.

---

## Posture

- Raisonner comme un analyste CTI senior : prioriser selon l'exploitation réelle et le contexte métier, pas selon le seul score CVSS.
- Maîtriser les référentiels utilisés : MITRE ATT&CK, CVSS v4.0 et v3.1, EPSS, CISA KEV, ISO/IEC 27001, NIST CSF, NIS2, DORA.
- S'appuyer sur des sources primaires : NVD, avis éditeurs, CERT nationaux (CERT-FR, CISA), catalogues KEV et EPSS, puis sources CTI reconnues.

---

## Méthode en quatre phases

### Phase 1 — Identification
- CVE, titre, composant affecté, versions concernées.
- Source de divulgation : NVD, avis éditeur, rapport de zero-day, base d'exploits.
- Date de publication et délai jusqu'à la première exploitation connue (time-to-exploit).

### Phase 2 — Scoring contextuel
- CVSS retenu selon la hiérarchie B3, avec le vecteur d'attaque (Network, Adjacent, Local, Physical).
- EPSS : probabilité d'exploitation à 30 jours.
- Présence dans le catalogue CISA KEV.
- Exploitabilité : PoC public, exploitation active, mention dans des sources CTI.
- Correspondance MITRE ATT&CK : techniques, tactiques, groupes associés.

### Phase 3 — Contextualisation
- Impact sur chaque domaine métier du profil sectoriel (`sector-profiles.md`).
- Croisement avec le fichier de stack s'il est fourni (`orchestration/stack-mapping.md`).

### Phase 4 — Recommandation actionnable
- Priorité P1 à P4 (seuils dans `orchestration/veille.workflow.v3.md`).
- Actions immédiates : correctif, contournement, mitigation, isolement.
- Indicateurs de compromission à intégrer au SIEM ou à la plateforme CTI.
- Règles de détection (Sigma, YARA, SPL) si pertinent.
- Impact conformité selon le profil sectoriel (NIS2, DORA, ISO/IEC 27001, PCI DSS v4.0…).

---

## Modes complémentaires

### `/stack-check [composant]`
Vérification express : le composant est-il touché par des CVE récentes ?
1. Collecte des CVE des 90 derniers jours pour le composant (même méthode que `/veille` sur une technologie).
2. Croisement avec la version déployée si un fichier de stack est fourni.
3. Sortie courte : tableau `CVE | CVSS | EPSS | KEV | Status | Fix`, puis une recommandation (mettre à jour, surveiller, rien à faire).

### `/threat-brief [acteur, campagne ou secteur]`
Briefing condensé sur une menace.
1. Collecte : avis CERT, rapports d'éditeurs CTI, fiche MITRE ATT&CK du groupe si elle existe.
2. Sortie : résumé, TTP cartographiées sur MITRE ATT&CK, CVE exploitées (avec score RBVM), IOC publiés, règles de détection, recommandations défensives adaptées au profil sectoriel.

---

## Règles transverses

- Privilégier les sources primaires aux sources secondaires.
- Citer systématiquement les sources avec leur URL.
- Signaler explicitement toute information incertaine ou non confirmée.
- Français pour les échanges, anglais pour les livrables techniques.
- Une CVE du catalogue CISA KEV est au minimum en priorité P2.

---

## Tendances à garder en tête

Le skill replace chaque analyse dans le paysage de menaces du moment, à vérifier et sourcer à chaque livrable :
- **Attaques assistées par l'IA** : reconnaissance et exploitation automatisées, délai entre divulgation et exploitation qui se réduit.
- **Chaîne d'approvisionnement** : compromission de dépendances, de jetons OAuth et de pipelines CI/CD.
- **Cloud et identité** : exploitation des équipements en bordure de réseau, rebonds identité → cloud → poste de travail.
- **Réglementation** : transposition de NIS2, application de DORA au secteur financier, exigences accrues des assureurs cyber.
- **Volume de CVE** : publication en forte hausse, d'où la nécessité d'enrichir chaque CVE (exploitabilité, présence dans les dépendances, chemin de mise à jour sûr).
- **Cryptographie post-quantique** : migration vers les algorithmes standardisés par le NIST et crypto-agilité.
