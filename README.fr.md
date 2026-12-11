# Veille-Parc pour Windows

<h1 align="center">Mon Projet</h1>

<p align="center">
  <img width="500" height="460" alt="Eco-tech logo: terminal planet and trees" src="https://github.com/user-attachments/assets/65b1cfd4-4fcb-43ab-8677-51bfb1f73802" />
</p>

*[English version](README.md)*

> **Édition Windows.** Ce dépôt contient la console admin pour Windows et le client Windows ([`client-windows/`](client-windows/README.fr.md)). Tout est compilé et testé sous Windows par GitHub Actions. L'édition Linux est dans [Veille-Parc-Linux-Win](https://github.com/llenn-4726/Veille-Parc-Linux-Win), l'application téléphone dans [Veille-Parc-Android](https://github.com/llenn-4726/Veille-Parc-Android). Toutes les éditions utilisent le même protocole : une console Windows peut superviser des PC Linux et des téléphones, et inversement.

## Installation sous Windows

Télécharge les fichiers depuis la [version latest](https://github.com/llenn-4726/Veille-Parc-Windows/releases/tag/latest) :

- **Ordinateur admin :** `Veille-Parc_<version>_x64-setup.exe` (ou le `.msi`). Windows 10 et 11 contiennent déjà le runtime WebView2 nécessaire à la console.
- **Chaque PC Windows à superviser :** `Veille-Parc-Client.exe`, voir [le README du client](client-windows/README.fr.md).

Les fichiers ne sont pas signés : Windows SmartScreen peut afficher *Windows a protégé votre ordinateur*. Clique sur **Informations complémentaires**, puis **Exécuter quand même**.

Sur l'ordinateur admin, autorise le port TCP 38741 depuis le réseau local uniquement. Dans PowerShell en administrateur :

```powershell
New-NetFirewallRule -DisplayName "Veille-Parc" -Direction Inbound -Protocol TCP -LocalPort 38741 -RemoteAddress LocalSubnet -Action Allow
```

Application de bureau multiplateforme pour la supervision du parc informatique du lycée. Elle utilise une fenêtre native Tauri 2, une interface JavaScript et un backend Rust. L'interface est en anglais par défaut ; le français se choisit sur l'écran de connexion ou dans **Paramètres**.

## Préparer l'environnement

Installer Node.js (npm inclus), Rust (`rustup`) et les Microsoft C++ Build Tools. Le runtime WebView2 fait déjà partie de Windows 10 et 11.

## Lancer en mode développement

Depuis la racine du dépôt :

```sh
npm install
npm run tauri dev
```

Relance `npm install` après chaque nouveau clone ou téléchargement du ZIP : le dossier `node_modules/` n'est pas dans le dépôt. Le premier lancement compile la partie Rust et prend quelques minutes.

Pour produire un installateur ou un binaire pour le système courant :

```sh
npm run tauri build
```

Les installeurs sont créés dans `src-tauri/target/release/bundle/nsis` (`.exe`) et `src-tauri/target/release/bundle/msi` (`.msi`). GitHub Actions fait la même chose à chaque push sur `main` et publie les fichiers dans la version `latest`.

## Compte administrateur

Au premier lancement, Veille-Parc demande de créer le compte administrateur (nom d'utilisateur et mot de passe d'au moins 8 caractères). La console, le code d'association et les réglages de notification restent verrouillés tant que tu n'es pas connecté.

- Le mot de passe est enregistré sous forme d'empreinte Argon2id dans `admin-account.json`, lisible uniquement par ton utilisateur sous Linux.
- Après 5 connexions ratées, les essais sont bloqués 30 secondes, puis deux fois plus longtemps à chaque nouvel échec (jusqu'à 15 minutes).
- La console se verrouille seule après 15 minutes sans activité clavier ou souris. Le délai se change, ou se désactive avec 0, dans **Paramètres**. Le bouton **Verrouiller** de la barre latérale la verrouille tout de suite.
- Les connexions, échecs, déconnexions, verrouillages automatiques et changements de mot de passe apparaissent dans le journal.
- **Mot de passe oublié :** ferme Veille-Parc, supprime `admin-account.json` du dossier de configuration, puis crée un nouveau compte. Les données de supervision sont conservées.

Le dossier de configuration est `~/.config/fr.lycee.veilleparc/` sous Linux et `%APPDATA%\fr.lycee.veilleparc\` sous Windows.

## Fonctionnalités

L'application lit le nom du PC, le système d'exploitation, l'occupation CPU/RAM, les volumes de disque (espace utilisé et restant), les adresses IP/masques/MAC des interfaces et le temps depuis le démarrage. Clique sur un PC pour développer ses détails : graphique CPU/RAM des 30 dernières minutes, stockage et réseau. La recherche accepte un nom de PC ou une adresse IP. Les postes déjà vus sont conservés dans `clients.json` et réapparaissent hors ligne au redémarrage de l'admin. Les informations locales sont actualisées toutes les quatre secondes.

## Journal, performances et alertes

- **Journal des sessions :** connexions et déconnexions des clients, IP source, refus du code d'association, connexions administrateur et échecs de notification. Cinq refus du code depuis la même IP en une minute créent une alerte de sécurité. Le journal conserve les événements pendant 90 jours et affiche les 10 000 plus récents.
- **Performances :** chaque rapport Linux est associé à la route reçue, une version de l'application et un identifiant de trace. Veille-Parc affiche CPU, RAM, disque, latence P95/P99 de réception, débit et erreurs HTTP sur les cinq dernières minutes. Les mesures brutes sont consultables sur 24 heures ; les percentiles agrégés par tranche de 15 minutes restent 30 jours.
- **Alertes de performance :** par défaut, le P95 CPU au-dessus de 85 %, RAM au-dessus de 90 % ou disque au-dessus de 95 %, ou la latence P95 du récepteur au-dessus de 800 ms pendant trois minutes ouvre un incident. Le taux d'erreur HTTP supérieur à 2 % pendant cinq minutes déclenche aussi une alerte. Les seuils et durées sont réglables dans **Notifications**. Le retour à la normale ferme l'incident et envoie un message de résolution si un webhook performance est configuré.
- **Notifications :** dans **Notifications**, clique sur l'application qui doit recevoir les alertes : Discord, Slack, Microsoft Teams, Telegram, WhatsApp, notifications push sur téléphone (ntfy) ou n'importe quel webhook HTTPS. Une fenêtre d'aide affiche les étapes et ne demande que ce dont cette application a besoin. Pour Telegram, **Détecter la conversation** trouve l'ID tout seul ; pour ntfy, un sujet secret est généré. Chaque canal choisit ses alertes (sécurité, postes hors ligne, performances), peut être testé avant d'être enregistré et peut être mis en pause. WhatsApp passe par CallMeBot, un service tiers gratuit, car WhatsApp n'a pas d'API officielle gratuite. Les messages sont envoyés dans la langue de l'interface. Les liens et clés restent dans le dossier de configuration utilisateur, avec des permissions privées sous Linux. Les URL de webhook des anciennes versions sont converties automatiquement en canaux. Quand un test échoue, l'application explique le problème en clair : la réponse du service (par exemple `Unknown Webhook`), le code HTTP et une piste pour corriger (lien supprimé, jeton incorrect, pas d'accès Internet, trop de requêtes…). **Tester tous les canaux** affiche le résultat de chaque canal actif. Les logos des applications sont inclus dans Veille-Parc : la console s'affiche de la même façon sans accès Internet (sources dans `ui/public/brands/README.md`).

## Ajouter un client Windows

L'application admin écoute les rapports clients sur le port TCP `38741` et affiche un code d'association dans **Associer un client**. Le code est créé automatiquement au premier démarrage et conservé dans le dossier de configuration. Dans le pare-feu, n'autorise ce port que depuis le réseau local de confiance. Les rapports HTTP ne sont pas chiffrés : ne pas exposer ce port à Internet ou à un réseau public.

Le client Windows se trouve dans `client-windows/` (voir [son README](client-windows/README.fr.md)) : double-clique sur `Veille-Parc-Client.exe`, saisis l'adresse IP admin et le code d'association, et il démarre ensuite avec Windows. Le client Linux est dans l'[édition Linux](https://github.com/llenn-4726/Veille-Parc-Linux-Win/tree/main/client-linux). Les deux clients envoient CPU, RAM, volumes, état réseau, IP/masque/MAC et temps de démarrage toutes les cinq secondes. Ils ne collectent pas de fichiers ni de processus et ne recherchent pas de machines sur le réseau. Après 15 secondes sans rapport, l'ordinateur apparaît déconnecté. Un poste hors ligne peut être retiré depuis ses détails (**Retirer ce poste de la liste**) ; il réapparaît s'il renvoie un rapport.

Chaque client est identifié par son nom d'hôte suivi d'un identifiant aléatoire conservé localement : deux PC portant le même nom (salle clonée) apparaissent séparément.

## Application téléphone (Android)

L'application Android [Veille-Parc-Android](https://github.com/llenn-4726/Veille-Parc-Android) affiche le parc sur un téléphone et peut envoyer les mesures du téléphone lui-même.

- **Vue du parc (lecture seule) :** dans **Associer un client**, clique sur **Activer l'accès téléphone**. Saisis dans l'appli l'adresse affichée (`IP:38741`) et le **code d'accès téléphone**. Ce code est distinct du code d'association : le code d'association permet seulement d'envoyer des rapports, il n'ouvre pas la vue du parc. L'accès téléphone est désactivé par défaut, peut être coupé à tout moment, et **Nouveau code** révoque l'ancien. Les codes refusés sont journalisés et comptés comme les codes d'association.
- **Ce téléphone comme client :** saisis le code d'association dans l'appli. Le téléphone apparaît alors avec l'étiquette **TÉLÉPHONE**, avec batterie, RAM et stockage. Android n'autorise pas les applis à lire l'utilisation du processeur : les téléphones ne déclenchent donc pas d'alerte CPU.

L'appli interroge `GET /api/mobile/overview` sur le même port, avec `Authorization: Bearer <code d'accès téléphone>`. La réponse est `403` quand l'accès téléphone est désactivé et `401` pour un mauvais code. Sinon, elle renvoie un JSON avec `admin` (mesures de ce PC), `clients` (mêmes champs que la console), `incidents` et `offlineAfterSecs`. Les rapports peuvent contenir les champs optionnels `deviceKind` (`"phone"`), `batteryPercent` et `batteryCharging` ; les ordinateurs ne les envoient pas. Comme les rapports, cet accès passe en HTTP simple : garde-le sur le réseau local de confiance.
