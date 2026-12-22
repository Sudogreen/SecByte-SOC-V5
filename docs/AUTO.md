# SecByte V5 • Flux automatique
> من بعد الإعداد الأول، خلي المنصة خدامة فالماك. الأحداث المسجّلة فالأرشيف كتوصل بلا تحميل ولا استيراد يدوي.
## 1. Essai rapide sur le Mac
Décompresse SecByte-SOC-V5.zip dans Téléchargements. Python 3.11 à 3.13 et Internet sont nécessaires pour le premier lancement.
```
cd "$HOME/Downloads/SecByte-SOC-V5"
bash Try-Auto.command
```
Ouvre http://127.0.0.1:3102 avec admin et le mot de passe affiché dans Terminal. Choisis Live, puis Live feed. Les premières lignes arrivent immédiatement, puis une ligne toutes les quatre secondes pendant 56 secondes. Ferme avec Ctrl+C.
[image]
Cette simulation écrit uniquement dans .simulation. Elle ne contacte aucun poste réel. Pour le vrai laboratoire, utilise les pages suivantes sur une nouvelle copie du projet.
---
# Wazuh • Collecte à la source
> ركّب وكيل وازوه فكل جهاز بغيتي تراقبو. تثبيت الوكيل فخادم الدومين بوحدو ما كيجمعش جميع السجلات المحلية ديال حواسيب الموظفين.
## 2. Activer les sources dans ton laboratoire
Installe Wazuh Agent sur DC01, les autres contrôleurs de domaine et les postes Windows ou Linux à suivre. Relie chaque agent au manager Wazuh, exemple 10.77.50.10. Vérifie leur état Active. Les équipements réseau doivent déjà envoyer leurs journaux au manager, par exemple via Syslog.
Sous Windows, vérifie la stratégie d’audit pour les ouvertures de session, la gestion des comptes, les groupes et Kerberos selon le rôle. Contrôle les filtres du canal Security. Ne duplique pas un bloc localfile existant. Certains événements, comme 4624, peuvent être exclus par un filtre.
Exemple de bloc de collecte du canal Security à adapter après sauvegarde dans le fichier ossec.conf de l’agent Windows. Ne collecte que les journaux autorisés de ton labo.
```
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
</localfile>
```
Après modification, vérifie la configuration et redémarre le service WazuhSvc depuis PowerShell administrateur. La collecte intégrale du canal peut augmenter fortement le volume.
## 3. Activer les archives sur le manager Ubuntu
Vérifie l’espace libre avant activation. L’archivage conserve aussi les événements sans alerte. Les journaux peuvent contenir des informations privées. Prévois une politique de conservation sur le serveur et le Mac.
```
df -h /var/ossec
sudo cp -n /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.pre-v5
sudoedit /var/ossec/etc/ossec.conf
```
Dans la section global existante, règle une seule fois ce paramètre.
```
<logall_json>yes</logall_json>
```
Redémarre le manager du labo, attends un événement et vérifie la présence du fichier.
```
sudo systemctl restart wazuh-manager
sudo systemctl is-active wazuh-manager
sudo ls -lh /var/ossec/logs/archives/archives.json
```
---
# Mac • Connexion au manager
> خاص الربط غير مرة وحدة. تأكّد من بصمة الخادم قبل قبول الاتصال. المفتاح الخاص كيبقى فالماك.
## 4. Préparer l’accès SSH
Le script cible une VM Ubuntu de laboratoire avec OpenSSH, Python 3.11 ou supérieur (Ubuntu 24.04 recommandé), groupe wazuh et compte administrateur autorisé à utiliser sudo. Vérifie que le Mac peut atteindre le port TCP 22 du manager sur le réseau privé. Ne publie aucun port sur Internet.
Sur la console de la VM, relève la signature de la clé SSH Ed25519 et vérifie le nom du compte.
```
whoami
python3 --version
sudo ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```
## 5. Sur le Mac, une seule fois
```
cd "$HOME/Downloads/SecByte-SOC-V5"
bash Connect-Wazuh.command
```
Indique l’IPv4 du manager et le nom du compte Ubuntu. Les valeurs proposées sont 10.77.50.10 et lab. Compare la signature SSH avec celle de la VM. SSH et sudo peuvent demander le mot de passe plusieurs fois.
Le script crée une clé dédiée dans .local et envoie uniquement sa partie publique avec les fichiers d’installation. Il crée sur la VM le compte système secbyte-feed, membre du groupe wazuh. Cette clé SSH est limitée au lecteur installé. Le groupe wazuh peut avoir accès à d’autres fichiers. Utiliser uniquement dans un lab autorisé.
L’installation remplace la clé du lecteur SecByte existant si tu relances la configuration. La dernière connexion configurée devient active. Attends le message Connection verified.
## 6. Au démarrage de chaque session
```
bash Start.command
```
Ouvre http://127.0.0.1:3100 puis Live → Live feed. Le compte admin et son mot de passe sont affichés dans le terminal de la console normale. Laisse ce terminal ouvert et le Mac éveillé. Tu peux fermer le navigateur sans arrêter le collecteur. La variante Docker ne lance pas ce connecteur.
---
# Contrôles et limites
> إلا بان الاتصال خدام وما بان حتى حدث، قارن أولاً السجل فالجهاز مع أرشيف وازوه. فرّق بين الحدث العادي والتنبيه اللي كيحتاج المراجعة.
## Réception
Receiving indique que le lecteur répond. Vérifie également Last contact et le compteur Events received. Ouvre une session normale sur un poste du laboratoire. Cherche le nom de la machine dans Live feed. Compare l’heure et le numéro avec le journal de la source et le fichier archives.json.
Le lecteur suit le fichier courant à partir de son début lors de la première connexion. Il lit jusqu’à 100 entrées par lot. L’interface se rafraîchit toutes les 3 secondes. Le délai total dépend aussi des agents et de Wazuh. La vue montre jusqu’à 100 correspondances parmi les 1 000 derniers événements.
Les machines apparaissent automatiquement à partir des métadonnées Wazuh. Le statut Unknown dans Assets ne prouve pas une panne. Le signal de présence de l’agent de mesures SecByte est distinct de Wazuh.
## Que déclenche une alerte ?
La console conserve un résumé des champs disponibles, pas le journal brut. Les niveaux Wazuh à partir de 7 créent une alerte. Les événements 4740, 4726, 4728, 4732, 4756 et 1102 ont aussi une priorité locale. Les événements 4624 et 4625 avec IP et compte alimentent SB-101 et SB-103. Les autres règles V4 nécessitent encore des signaux normalisés.
## Connexion interrompue
Retrying indique une nouvelle tentative après 5 secondes. Contrôle SSH, le compte, l’espace disque et la lecture du fichier. Ne désactive pas la vérification de la clé de l’hôte. Sur Ubuntu, vérifie les droits avec cette commande.
```
sudo -u secbyte-feed test -r /var/ossec/logs/archives/archives.json \
  && echo "Lecture OK"
```
Le curseur est enregistré avec les événements dans SQLite. Reprise sur le fichier courant, sans relecture automatique des archives compressées. Une rotation pendant un arrêt peut laisser une lacune. Surveille Rejected records et les changements de fichier. Les lignes mal formées, de plus de 1 Mio ou trop en avance peuvent être écartées.
## Arrêter ou révoquer
Arrête le terminal par Ctrl+C. Renomme .local/stream.json en stream.off pour démarrer sans collecte. Pour révoquer la clé, l’administrateur peut déplacer le fichier authorized_keys du compte dédié hors de /var/lib/secbyte-feed/.ssh après arrêt. Ne publie jamais les données du lab.
