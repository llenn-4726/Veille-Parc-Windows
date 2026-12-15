# Veille-Parc pour Windows

<h1 align="center">Mon Projet</h1>

<p align="center">
  <img width="500" height="460" alt="Eco-tech logo: terminal planet and trees" src="https://github.com/user-attachments/assets/65b1cfd4-4fcb-43ab-8677-51bfb1f73802" />
</p>

*[English version](README.md)*

> **Édition Windows.** Ce dépôt contient la console admin pour Windows et le client Windows ([`client-windows/`](client-windows/README.fr.md)). Tout est compilé et testé sous Windows par GitHub Actions. L'édition Linux est dans [Veille-Parc-Linux-Win](https://github.com/llenn-4726/Veille-Parc-Linux-Win), l'application téléphone dans [Veille-Parc-Android](https://github.com/llenn-4726/Veille-Parc-Android). Toutes les éditions utilisent le même protocole : une console Windows peut superviser des PC Linux et des téléphones, et inversement.

Application de bureau pour la supervision du parc informatique du lycée. Elle utilise une fenêtre native Tauri 2, une interface JavaScript et un backend Rust. L'interface est en anglais par défaut ; le français se choisit sur l'écran de connexion ou dans **Paramètres**.

## Installation sous Windows

Télécharge les fichiers depuis la [version latest](https://github.com/llenn-4726/Veille-Parc-Windows/releases/tag/latest) :

- **Ordinateur admin :** `Veille-Parc_<version>_x64-setup.exe` (ou le `.msi`). Windows 10 et 11 contiennent déjà le runtime WebView2 nécessaire à la console.
- **Chaque PC Windows à superviser :** `Veille-Parc-Client.exe`, voir [le README du client](client-windows/README.fr.md).

Les fichiers ne sont pas signés : Windows SmartScreen peut afficher *Windows a protégé votre ordinateur*. Clique sur **Informations complémentaires**, puis **Exécuter quand même**.

Sur l'ordinateur admin, autorise le port TCP 38741 depuis le réseau local uniquement. Dans PowerShell en administrateur :

```powershell
New-NetFirewallRule -DisplayName "Veille-Parc" -Direction Inbound -Protocol TCP -LocalPort 38741 -RemoteAddress LocalSubnet -Action Allow
```

Les rapports chiffrés (client Windows 0.5, client Linux 0.4, application Android 1.2 et plus récents) et l'application téléphone utilisent le point d'accès HTTPS sur le port 38742 (voir [Ajouter un client Windows](#ajouter-un-client-windows) et [Application téléphone](#application-téléphone-android)). Pour l'autoriser depuis le réseau local :

```powershell
New-NetFirewallRule -DisplayName "Veille-Parc HTTPS" -Direction Inbound -Protocol TCP -LocalPort 38742 -RemoteAddress LocalSubnet -Action Allow
```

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

## Comptes et rôles

Au premier lancement, Veille-Parc demande de créer le premier compte administrateur. La console, le code d'association et les réglages de notification restent verrouillés tant que tu n'es pas connecté. Les administrateurs ajoutent ensuite un compte par personne dans **Paramètres → Utilisateurs** : le journal indique alors qui a fait quoi.

| Rôle | Peut |
| --- | --- |
| Lecture seule | Voir le parc, les indicateurs, les alertes, les tickets et les performances ; exporter en CSV |
| Technicien | Aussi modifier les fiches d'inventaire, lancer ou terminer une maintenance, ouvrir et clore des tickets, voir le code d'association |
| Administrateur | Tout, dont les utilisateurs, la politique de sécurité, les notifications, l'accès téléphone, les objectifs de service, le verrouillage automatique et le journal |

L'interface masque ce qu'un rôle ne peut pas utiliser, et la console refuse la commande de toute façon. Un changement de rôle, un compte désactivé ou supprimé s'applique dès l'action suivante, sans déconnexion.

- **Nouveaux comptes :** l'administrateur choisit le rôle et un mot de passe provisoire (**Générer** en tire un au hasard). La personne doit le remplacer à sa première connexion avant d'utiliser la console. **Mot de passe** définit un nouveau mot de passe provisoire pour quelqu'un qui a oublié le sien, et **Réinit. 2FA** retire l'application d'authentification de quelqu'un qui a perdu son téléphone.
- **Politique de mot de passe :** au moins 12 caractères par défaut (de 10 à 64 dans **Paramètres → Politique de sécurité**). Sont refusés les mots de passe courants (« Password2024! », « azertyuiop… »), ceux qui contiennent le nom d'utilisateur, les chiffres seuls, les suites comme « abcdef » ou « 123456 » et ceux qui ont trop peu de caractères différents. Le nouveau mot de passe doit être différent de l'actuel.
- **Double authentification obligatoire (politique facultative) :** les comptes sans application d'authentification doivent en lier une à leur prochaine connexion. Un administrateur ne peut l'imposer qu'après l'avoir activée sur son propre compte, et personne ne peut alors désactiver la sienne.
- **Blocages :** après 5 connexions ratées sur la console, les essais sont bloqués 30 secondes, puis deux fois plus longtemps à chaque nouvel échec (jusqu'à 15 minutes). Après 10 échecs de suite, le compte lui-même est bloqué 30 minutes, même après un redémarrage ; **Débloquer** lève le blocage.
- **Toujours un administrateur :** le dernier administrateur actif ne peut être ni rétrogradé, ni désactivé, ni supprimé, et personne ne peut désactiver ou supprimer son propre compte.
- Les mots de passe sont enregistrés sous forme d'empreinte Argon2id dans `accounts.json`, lisible uniquement par ton utilisateur sous Linux. Une console antérieure à la version 0.4 transforme son `admin-account.json` en premier compte administrateur au premier démarrage.
- La console se verrouille seule après 15 minutes sans activité clavier ou souris. Le délai se change, ou se désactive avec 0, dans **Paramètres**. Le bouton **Verrouiller** de la barre latérale la verrouille tout de suite.
- **Double authentification :** dans **Paramètres**, **Activer la double authentification** affiche un QR code à scanner avec une application d'authentification (Google Authenticator, Microsoft Authenticator, Authy, FreeOTP…), puis demande un premier code. La connexion demande ensuite le mot de passe et le code à 6 chiffres de l'application. Dix codes de secours à usage unique sont affichés une seule fois, pour se connecter sans le téléphone ; **Nouveaux codes de secours** les remplace. La désactivation demande le mot de passe et un code. Les codes suivent la RFC 6238 (30 secondes, un pas de décalage d'horloge toléré) ; un code ne peut pas servir deux fois et un code faux compte comme un échec de connexion. Le secret est conservé dans `accounts.json` ; seule une empreinte de chaque code de secours est conservée.
- Les connexions, échecs, déconnexions, verrouillages automatiques, blocages de compte, changements de mot de passe et de double authentification, et chaque modification des utilisateurs ou de la politique de sécurité apparaissent dans le journal.
- **Mot de passe oublié :** demande un mot de passe provisoire à un administrateur. Si aucun administrateur ne peut se connecter, ferme Veille-Parc, supprime `accounts.json` du dossier de configuration, puis crée un nouveau compte. Les données de supervision sont conservées.

**Apparence :** **Paramètres → Apparence** choisit le thème (Système, qui suit le mode clair ou sombre de l'ordinateur, Clair ou Sombre) et la couleur d'accent (vert, bleu, violet, orange, rose, bleu canard). Le choix est enregistré avec les préférences de la console et s'applique aussi à l'écran de connexion.

Le dossier de configuration est `~/.config/fr.lycee.veilleparc/` sous Linux et `%APPDATA%\fr.lycee.veilleparc\` sous Windows.

## Fonctionnalités

L'application lit le nom du PC, le système d'exploitation, l'occupation CPU/RAM, les volumes de disque (espace utilisé et restant), les adresses IP/masques/MAC des interfaces et le temps depuis le démarrage. Clique sur un PC pour développer ses détails : graphique CPU/RAM des 30 dernières minutes, stockage et réseau. La recherche accepte un nom de PC ou une adresse IP. Les postes déjà vus sont conservés dans `clients.json` et réapparaissent hors ligne au redémarrage de l'admin. Les informations locales sont actualisées toutes les quatre secondes.

## Emplacements, inventaire et historique des incidents

- **Emplacements :** ouvre un PC et clique sur **Modifier la fiche** pour le placer dans un emplacement (par exemple Salle 101, CDI, Administration). L'emplacement s'affiche à côté du nom du PC. Le menu **Tous les emplacements** filtre la liste des ordinateurs, les alertes et l'historique des incidents ; il propose aussi **Sans emplacement**.
- **Fiche d'inventaire :** la même fenêtre enregistre le responsable ou le service, le n° d'inventaire, la date d'achat, la fin de garantie et des notes libres. Le PC développé affiche cette fiche. Une étiquette prévient quand la garantie se termine dans les 60 jours ou est déjà terminée. Les fiches sont conservées dans `devices.json`, avec des permissions privées sous Linux, et chaque modification est inscrite au journal.
- **Historique des incidents :** sous les alertes actives, **Historique des incidents** liste les pannes et les incidents de performance passés sur 7 jours, 30 jours, 90 jours ou 12 mois. Il affiche le nombre d'incidents, le temps hors ligne, la durée moyenne et les incidents encore ouverts, puis un résumé par PC (fréquence des pannes, durée d'indisponibilité) et chaque incident avec sa pire valeur, sa durée et son issue (revenu à la normale, reconnecté, retiré de la liste, console redémarrée). Une panne commence au dernier rapport reçu. Les incidents sont conservés 12 mois dans `incident-history.json`. Le PC développé affiche aussi son nombre d'incidents et son temps hors ligne sur les 30 derniers jours.

## Interventions, maintenance et export CSV

- **Interventions :** la page **Interventions** liste les tickets par PC : le problème, l'action réalisée, qui a ouvert et clôturé le ticket et quand. Dans le centre d'alertes, **Ouvrir un ticket** crée un ticket déjà rempli et lié à l'alerte ; l'alerte affiche alors **Ticket n° n ouvert** et l'historique des incidents affiche le numéro du ticket à côté de l'incident. Un ticket peut aussi être ouvert depuis un PC développé (**Nouvelle intervention**) ou depuis la page Interventions. La clôture demande l'action réalisée ; un ticket clôturé peut être rouvert. Les tickets sont conservés dans `tickets.json` et chaque ouverture ou clôture est inscrite au journal.
- **Mode maintenance :** dans un PC développé, **Mettre en maintenance** suspend ses alertes de panne et de performance pendant 1 heure, 4 heures, 8 heures, 1 jour, 1 semaine ou jusqu'à ce que tu la termines, avec un motif facultatif. Pendant la maintenance, le PC ne déclenche aucune alerte, n'envoie aucune notification et n'ajoute rien à l'historique des incidents ; son état affiche **Maintenance**. La mise en maintenance clôt les incidents ouverts du PC. À la fin, les alertes reprennent toutes seules ; si le PC est encore hors ligne, une nouvelle panne commence à ce moment-là. Les maintenances sont conservées dans `maintenance.json`.
- **Export CSV :** **Exporter en CSV** enregistre un fichier dans le dossier Téléchargements : la liste des ordinateurs (état, dernier rapport, mesures, fiche d'inventaire, incidents et temps hors ligne sur 30 jours), l'historique des incidents, les tickets, ou les métriques par tranche de 15 minutes des dernières 24 heures, 7 jours ou 30 jours (page **Performances**). Chaque export suit les filtres de la page (emplacement, recherche, période, état des tickets). Les fichiers utilisent les séparateurs de la langue de l'interface (français : `;` et virgule décimale) et commencent par une marque d'ordre des octets UTF-8 : les tableurs lisent correctement les accents. Un texte qui serait exécuté comme une formule dans un tableur est écrit comme du texte simple.

## Indicateurs clés et niveaux de service

**Indicateurs** présente le parc sur les 7, 30 ou 90 derniers jours, chaque chiffre comparé à la période précédente :

- **Disponibilité :** part du temps des appareils sans panne.
- **MTTR** (temps moyen de rétablissement) : durée moyenne des pannes terminées sur la période.
- **MTBF** (temps moyen entre pannes) : temps des appareils sans panne divisé par le nombre de pannes.
- **Incidents par semaine :** pannes et incidents de performance.
- **Tickets ouverts** et **résolution des tickets :** délai moyen entre l'ouverture et la clôture d'un ticket.

Les chiffres portent sur les appareils actuellement dans la liste. La maintenance planifiée ne déclenche pas d'incident : elle compte donc comme temps disponible.

Chaque emplacement peut avoir un **niveau de service** : un objectif de disponibilité (par exemple 99,5 %) et un délai de rétablissement des pannes (par exemple 4 heures). Un emplacement respecte son niveau de service s'il atteint l'objectif et que chaque panne a été rétablie à temps. Les objectifs sont conservés dans `sla.json`, et chaque modification est inscrite au journal d'activité.

## Versions des clients

Chaque client envoie son type et sa version avec ses rapports (client Linux 0.3.0 ou plus récent, client Windows 0.4.0 ou plus récent, application Android 1.1.0 ou plus récente). Un PC développé affiche son client et sa version sous **Client**. Un PC est signalé **Client obsolète** quand sa version est plus ancienne que la plus récente connue de la console ou vue dans le parc, ou quand le client est trop ancien pour envoyer sa version. Un bandeau au-dessus de la liste des ordinateurs compte les PC à mettre à jour et donne la dernière version de chaque client. La page **Performances** affiche la version du client de chaque PC, et l'export CSV des ordinateurs contient le client, sa version et s'il est à jour.

## Journal, performances et alertes

- **Journal d'activité :** connexions et échecs, chaque modification faite dans la console avec le compte qui l'a faite, connexions et déconnexions des clients, IP source, refus du code d'association, notifications, exports et sauvegardes. Filtre par période (24 heures à tout le journal), par catégorie (sécurité et comptes, ordinateurs, alertes, interventions, exports et sauvegardes) et par texte libre ; **Exporter en CSV** enregistre tous les événements retenus, avec date, utilisateur, ordinateur, IP, détail et code d'événement. Cinq codes refusés depuis la même IP en une minute déclenchent une alerte de sécurité. Le journal est conservé 90 jours par défaut ; choisis de 30 jours à 2 ans sous le tableau. Le journal est réservé aux administrateurs.
- **Sauvegarde chiffrée :** **Paramètres → Sauvegarde chiffrée** enregistre les comptes, les réglages, les PC associés, l'inventaire, les tickets, l'historique des incidents, les objectifs de service, le certificat téléphone et le journal dans un seul fichier `.vpbackup`, dans le dossier Téléchargements. Le fichier est chiffré avec un mot de passe que tu choisis (dérivation de clé Argon2id, ChaCha20-Poly1305) : sans le mot de passe il ne révèle rien, et un fichier modifié est refusé. **Restaurer et redémarrer** demande le mot de passe de la sauvegarde et ton propre mot de passe, vérifie le fichier, puis redémarre la console avec les données restaurées ; les fichiers remplacés sont gardés dans `before-restore-<heure>/` du dossier de configuration. Les mesures (reconstituées en un jour) ne font pas partie de la sauvegarde.
- **Performances :** chaque rapport est associé à la route reçue, la version du client et un identifiant de trace. Veille-Parc affiche CPU, RAM, disque, latence P95/P99 de réception, débit et erreurs HTTP sur les cinq dernières minutes. Les mesures brutes sont consultables sur 24 heures ; les percentiles agrégés par tranche de 15 minutes restent 30 jours.
- **Alertes de performance :** par défaut, le P95 CPU au-dessus de 85 %, RAM au-dessus de 90 % ou disque au-dessus de 95 %, ou la latence P95 du récepteur au-dessus de 800 ms pendant trois minutes ouvre un incident. Le taux d'erreur HTTP supérieur à 2 % pendant cinq minutes déclenche aussi une alerte. Les seuils et durées sont réglables dans **Notifications**. Le retour à la normale ferme l'incident et envoie un message de résolution si un webhook performance est configuré.
- **Notifications :** dans **Notifications**, clique sur l'application qui doit recevoir les alertes : Discord, Slack, Microsoft Teams, Telegram, WhatsApp, notifications push sur téléphone (ntfy) ou n'importe quel webhook HTTPS. Une fenêtre d'aide affiche les étapes et ne demande que ce dont cette application a besoin. Pour Telegram, **Détecter la conversation** trouve l'ID tout seul ; pour ntfy, un sujet secret est généré. Chaque canal choisit ses alertes (sécurité, postes hors ligne, performances), peut être testé avant d'être enregistré et peut être mis en pause. WhatsApp passe par CallMeBot, un service tiers gratuit, car WhatsApp n'a pas d'API officielle gratuite. Les messages sont envoyés dans la langue de l'interface. Les liens et clés restent dans le dossier de configuration utilisateur, avec des permissions privées sous Linux. Les URL de webhook des anciennes versions sont converties automatiquement en canaux. Quand un test échoue, l'application explique le problème en clair : la réponse du service (par exemple `Unknown Webhook`), le code HTTP et une piste pour corriger (lien supprimé, jeton incorrect, pas d'accès Internet, trop de requêtes…). **Tester tous les canaux** affiche le résultat de chaque canal actif. Les logos des applications sont inclus dans Veille-Parc : la console s'affiche de la même façon sans accès Internet (sources dans `ui/public/brands/README.md`).

## Ajouter un client Windows

L'application admin affiche un code d'association dans **Associer un client**. Le code est créé automatiquement au premier démarrage et conservé dans le dossier de configuration. Les rapports arrivent en HTTPS sur le port TCP `38742`, avec le certificat propre à la console, utilisé aussi par l'application téléphone (voir [Application téléphone](#application-téléphone-android)), et en HTTP clair sur `38741` pour les anciens clients. Dans le pare-feu, n'autorise ces deux ports que depuis le réseau local de confiance, jamais depuis Internet.

**Rapports chiffrés :** **Associer un client → Rapports chiffrés** affiche le port HTTPS, l'empreinte du certificat et un **code de vérification** de 16 caractères (ses 8 premiers octets). Saisi dans un client lors de l'association, ce code lui fait accepter uniquement le certificat de cette console ; sans lui, le client fait confiance au premier certificat reçu et le garde. Les clients Linux 0.4, Windows 0.5 et Android 1.2 et suivants envoient leurs rapports en HTTPS ; un PC développé indique si ses rapports sont chiffrés, et la section compte les ordinateurs encore en HTTP clair. **Refuser les rapports en HTTP clair** rend ensuite HTTPS obligatoire. Les anciens clients n'envoient plus rien tant qu'ils ne sont pas mis à jour.

Le client Windows se trouve dans `client-windows/` (voir [son README](client-windows/README.fr.md)) : double-clique sur `Veille-Parc-Client.exe`, saisis l'adresse IP admin, le code d'association et le code de contrôle, et il démarre ensuite avec Windows. Le client Linux est dans l'[édition Linux](https://github.com/llenn-4726/Veille-Parc-Linux-Win/tree/main/client-linux). Les deux clients envoient CPU, RAM, volumes, état réseau, IP/masque/MAC et temps de démarrage toutes les cinq secondes. Ils ne collectent pas de fichiers ni de processus et ne recherchent pas de machines sur le réseau. Après 15 secondes sans rapport, l'ordinateur apparaît déconnecté. Un poste hors ligne peut être retiré depuis ses détails (**Retirer ce poste de la liste**) ; il réapparaît s'il renvoie un rapport.

Chaque client est identifié par son nom d'hôte suivi d'un identifiant aléatoire conservé localement : deux PC portant le même nom (salle clonée) apparaissent séparément.

## Application téléphone (Android)

L'application Android [Veille-Parc-Android](https://github.com/llenn-4726/Veille-Parc-Android) affiche le parc sur un téléphone et peut envoyer les mesures du téléphone lui-même.

- **Vue du parc (lecture seule), un code par téléphone :** dans **Associer un client**, clique sur **Activer l'accès téléphone**, puis **Ajouter un téléphone**. Donne-lui un nom et une durée de validité (30 jours, 90 jours, 1 an ou sans expiration). La console affiche une seule fois le code propre à ce téléphone, avec un QR code d'un lien `veilleparc://pair` qui contient l'adresse, le code et l'empreinte du certificat. L'appli (1.2 et suivantes) le scanne ou ouvre le lien et se connecte directement en HTTPS. La liste montre chaque téléphone avec qui l'a ajouté, sa dernière utilisation et depuis quelle IP, et sa date d'expiration. **Révoquer** coupe le code d'un téléphone immédiatement sans toucher aux autres. Seule une empreinte SHA-256 de chaque code est conservée. Les codes des téléphones sont distincts du code d'association, qui ne permet que d'envoyer des rapports. L'accès téléphone est désactivé par défaut et peut être coupé à tout moment. Les codes refusés sont journalisés et comptés comme les codes d'association ; un code expiré reçoit `401` avec `{"error":"expired"}`. Le code partagé des consoles antérieures à 0.4 apparaît comme **Code partagé (avant 0.4)** jusqu'à sa révocation.
- **Connexion chiffrée (HTTPS) :** la console sert aussi la vue du parc en HTTPS sur le port `38742`, avec un certificat qu'elle crée au premier démarrage. **Associer un client** affiche l'adresse HTTPS et l'empreinte SHA-256 du certificat. L'appli (version 1.1 et suivantes) affiche l'empreinte à la première connexion, puis refuse tout autre certificat.
- **Hors du réseau local :** par défaut, la vue du parc ne répond qu'aux téléphones du réseau local ou d'un VPN (WireGuard, Tailscale). **Autoriser les téléphones hors du réseau local** l'ouvre aux autres réseaux, en HTTPS uniquement. Un VPN est plus sûr que l'ouverture d'un port sur la box. Voir [Accès distant](docs/remote-access.fr.md) pour les règles réseau, le modèle de menace et les prochaines étapes.
- **Ce téléphone comme client :** saisis le code d'association dans l'appli. Le téléphone apparaît alors avec l'étiquette **TÉLÉPHONE**, avec batterie, RAM et stockage. Android n'autorise pas les applis à lire l'utilisation du processeur : les téléphones ne déclenchent donc pas d'alerte CPU.

L'appli interroge `GET /api/mobile/overview` sur le même port, avec `Authorization: Bearer <code du téléphone>`. La réponse est `403` quand l'accès téléphone est désactivé et `401` pour un mauvais code. Sinon, elle renvoie un JSON avec `admin` (mesures de ce PC), `clients` (mêmes champs que la console), `incidents` et `offlineAfterSecs`. Les rapports peuvent contenir les champs optionnels `deviceKind` (`"phone"`), `batteryPercent` et `batteryCharging` ; les ordinateurs ne les envoient pas. Sur le port `38741`, cet accès passe en HTTP simple et ne répond qu'au réseau local et aux VPN ; `https://IP:38742/api/mobile/overview` sert le même JSON en TLS. Une requête refusée à cause de son réseau reçoit `403` avec `{"error":"lan-only"}` ou `{"error":"https-required"}`.
