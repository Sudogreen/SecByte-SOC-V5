# SecByte SOC V5 • Laboratoire de supervision

Cette version autonome du projet de fin d’études regroupe inventaire, télémétrie, événements, alertes et suivi des incidents. Conservez votre projet original séparément. Aucune migration de l’ancienne base.

## Nouveauté V5 • Live feed

Lisez [le guide du connecteur](docs/AUTO.md) ou docs/SecByte-V5-Connexion.pdf.

- Pour tester sans VM, lancez **bash Try-Auto.command**, connectez-vous sur le port 3102 et choisissez Live → Live feed. Base simulée séparée.
- Pour le vrai labo, activez les archives sur le manager Ubuntu, puis **bash Connect-Wazuh.command** une fois et **bash Start.command** à chaque démarrage sur le Mac. Console locale sur le port 3100. Ne lancez pas le script de connexion sur un serveur de production.
- Ne partagez jamais les dossiers .local et .simulation. Le premier contient notamment la clé SSH privée du lecteur.

## Premier démarrage sur Mac

Décompressez l’archive dans Téléchargements. Dans Terminal, exécutez

    cd ~/Downloads/SecByte-SOC-V5
    bash Start.command

Python 3.12 recommandé (3.11 à 3.13). Internet est nécessaire pour installer les dépendances Python au premier lancement. L’interface Next.js compilée est incluse. Le navigateur ouvre http://127.0.0.1:3100. Connectez-vous avec admin et le mot de passe affiché dans Terminal. Laissez ce terminal ouvert. Ctrl+C arrête le serveur. Pour redémarrer, relancez la même commande.

Le dossier privé .local contient la base SQLite lab.db et le mot de passe en clair admin.txt. Ne partagez ni ce dossier ni les captures de vos identifiants. Sauvegardez le dossier après arrêt. Si le port est occupé, préfixez les commandes du serveur et de l’agent avec SECBYTE_PORT=3101.

![Tableau de bord](docs/dashboard.png)

## Démonstration

1. Ouvrez Demo puis une alerte. Créez un incident, ouvrez Manage, ajoutez une note et sélectionnez Resolved. Consultez Audit log.
2. Dans Events, choisissez Import Wazuh, un équipement de démonstration et docs/wazuh-example.json. Le fichier contient une alerte fictive datée. Les imports JSON ou JSONL sont manuels, limités à 250 alertes pour un équipement et à 2 Mo. Vérifiez que les descriptions ne contiennent pas de données privées.
3. Exportez un rapport PDF et un inventaire CSV. Les données Demo sont simulées. Live démarre vide. Les deux modes sont séparés logiquement dans la même base.

## Mesurer son Mac

Dans Live → Assets → Add asset, créez Mac01 avec 127.0.0.1. Cliquez sur Key et copiez la clé privée. Ouvrez un deuxième terminal.

    cd ~/Downloads/SecByte-SOC-V5
    bash Agent.command

Collez la clé au prompt masqué et validez. Ouvrez Telemetry et attendez environ 15 secondes. L’agent envoie uniquement CPU, RAM et occupation du disque local. Pour une seule mesure, ajoutez --once. Arrêtez avec Ctrl+C. La révocation ou le renouvellement invalide la clé précédente.

## Développement

Après un premier démarrage natif, lancez make test pour les tests Python. Pour modifier l’interface, utilisez Node 24 et make build puis redémarrez le serveur. Le code React se trouve dans frontend/components/Console.tsx et les routes dans backend/app/main.py.

## Variante Docker avec PostgreSQL

Arrêtez le serveur natif puis lancez bash Docker.command avec Docker Desktop actif. Les identifiants et la base sont indépendants. Conservez .local/docker.env avec le volume PostgreSQL. Arrêt avec bash Docker.command stop. Pour préparer l’agent local sans lancer le serveur natif, utilisez python3.12 -m venv .venv puis .venv/bin/python -m pip install psutil. La variante Docker reste à valider sur Mac.

## Périmètre

Console locale mono-administrateur réservée au laboratoire. Ne pas publier sur Internet. Le connecteur natif lit les archives Wazuh par SSH après la configuration décrite dans docs/AUTO.md. Sans ce connecteur, seules les mesures locales arrivent automatiquement. Docker ne lance pas le connecteur.

## Parcours analyste V4

- Overview présente les alertes ouvertes par priorité, les volumes et les équipements les plus actifs. Le sélecteur de durée concerne le graphique Event activity. Les autres compteurs décrivent le dernier instantané, limité à 1 000 événements, 500 alertes et 500 incidents.
- Dans Threat hunting, choisissez High & critical et sélectionnez une case pour ouvrir les événements de cet équipement sur cette heure locale. La grille couvre 23 heures complètes et l’heure en cours. En démonstration, elle utilise le dernier événement comme repère. Reset retire les filtres.
- Dans Alerts, ouvrez une ligne pour comparer les cinq événements les plus proches sur le même équipement et consulter le JSON normalisé. La proximité temporelle ne prouve pas de lien causal. Acknowledge confirme la prise en charge. Create incident ouvre un dossier suivi dans Incidents.
- Les visuels de démonstration sont dans docs. Le jeu de données initial est généré une seule fois à la création de la base. Utilisez un nouveau dossier pour découvrir le scénario V4.

Références de conception
- [Elastic Security, détails des alertes](https://www.elastic.co/docs/solutions/security/detect-and-alert/view-detection-alert-details)
- [Wazuh, visualisation et investigation](https://documentation.wazuh.com/current/getting-started/components/wazuh-dashboard.html)

Interface SecByte indépendante. Police Inter distribuée avec sa licence dans docs/Inter-LICENSE.txt.

## V4 • Détections

Ouvrez **Detections** en mode Demo pour découvrir huit règles et leurs résultats. Sélectionnez une règle, puis une ligne du tableau pour consulter les événements et créer un incident. Utilisez **Import signals** avec **docs/signals-example.json** sur un équipement de démonstration. Le jeu de test contient 57 événements fictifs. Il doit produire huit alertes au premier import sur un équipement vierge, zéro au deuxième. Évitez de le charger en mode Live.

Voir [Guide des détections](docs/DETECTIONS.md). Le moteur travaille à l’import. Il n’installe ni sonde réseau ni agent de collecte de journaux Windows.
