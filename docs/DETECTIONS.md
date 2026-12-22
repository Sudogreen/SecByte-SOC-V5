# SecByte Detection Engine

Le moteur applique des règles locales lors de l’import. Il ne lance aucune action de blocage. Un score fixe donne une priorité de revue. Il ne mesure ni la probabilité d’une attaque ni sa réussite. Les codes MITRE ATT&CK servent de pistes pour l’analyste.

| Code | Signal fourni | Condition par équipement | Risque | Piste ATT&CK |
|---|---|---|---|---|
| SB-101 | login_failure | 5 échecs par IP et compte sur 5 min | 72 | [T1110](https://attack.mitre.org/techniques/T1110/) |
| SB-102 | connection_denied | 10 ports distincts par IP sur 60 s | 62 | [T1046](https://attack.mitre.org/techniques/T1046/) |
| SB-103 | login_success | Succès après au moins 3 échecs du même couple IP et compte sur 10 min | 91 | [T1078](https://attack.mitre.org/techniques/T1078/) |
| SB-104 | admin_grant | Attribution d’un rôle administratif | 84 | [T1098](https://attack.mitre.org/techniques/T1098/) |
| SB-105 | remote_login | 3 hôtes distants distincts par compte sur 5 min | 78 | [T1021](https://attack.mitre.org/techniques/T1021/) |
| SB-106 | file_encrypted | 15 fichiers distincts signalés comme chiffrés sur 60 s | 96 | [T1486](https://attack.mitre.org/techniques/T1486/) |
| SB-107 | dns_nxdomain | 20 noms distincts introuvables sur 2 min | 56 | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) |
| SB-108 | outbound_transfer | Au moins 100 Mio vers une même destination sur 5 min | 76 | [T1048](https://attack.mitre.org/techniques/T1048/) |

## Import

Dans Detections, utilisez un fichier JSON ou JSONL de 1 à 250 événements par équipement, jusqu’à 2 Mo. L’API authentifiée POST /api/v1/detections/import?demo=false accepte un objet contenant asset (ID de l’équipement) et records (liste). Les colonnes correspondent au fichier signals-example.json.

Chaque événement contient timestamp (ISO 8601 avec fuseau), kind et les champs requis. Fournissez src (IP) et user pour les connexions utilisateur, src et port pour les refus réseau, user et target pour les attributions et connexions distantes. Pour les autres règles, target désigne un identifiant de fichier, un nom DNS ou une destination. Pour les transferts, bytes représente le volume du transfert individuel. Utilisez event_id pour distinguer deux enregistrements autrement identiques. Évitez les secrets. Les champs et échantillons sont stockés en base locale.

Dans Events → Import Wazuh, les événements Windows 4624 et 4625 avec data.win.system.eventID, data.win.eventdata.targetUserName et data.win.eventdata.ipAddress exploitable alimentent aussi SB-101 et SB-103. Le journal Wazuh et sa représentation normalisée sont deux entrées distinctes. Les alertes Wazuh de niveau 7 ou plus restent disponibles indépendamment. Un événement sans IP exploitable ne contribue pas à cette corrélation.

## Interprétation

Les fenêtres utilisent l’heure des événements. Le moteur rapproche les lots du même équipement et du même espace, ignore les doublons exacts et regroupe les alertes de même clé pendant la durée de la règle. Une connexion réussie remet à zéro les échecs précédents du couple. Une arrivée tardive peut créer une alerte mais ne corrige pas celles déjà émises. Les détails gardent jusqu’à cinq échantillons au moment du déclenchement. La vue analyse les 500 dernières alertes de l’espace.

Une sauvegarde, une panne DNS ou un changement approuvé peuvent produire un signal. Vérifiez les journaux sources avant de conclure. Les signaux de chiffrement et de transfert doivent provenir de votre télémétrie. Le moteur ne lit pas les fichiers, ne capture pas les paquets et ne déduit pas le protocole d’un volume transféré. Le mode Live reste local. L’agent CPU, mémoire et disque ne collecte pas ces huit types de signaux.
