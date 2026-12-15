# Client Veille-Parc pour Windows

*[English version](README.md)*

Le client lit les ressources du PC et envoie un rapport à la console admin toutes les 5 secondes : processeur, RAM, volumes, état du réseau, IP/masque/MAC et durée de fonctionnement. Chaque rapport indique aussi le type et la version du client (`windows`, 0.5.0), pour que la console signale les clients obsolètes. Il ne collecte ni fichiers, ni processus, ni mots de passe, et il ne scanne pas le réseau. Il utilise le même protocole que le client Linux. Les rapports sont chiffrés (HTTPS) et ne vont qu'à ton ordinateur admin.

## Installation

1. Sur l'ordinateur admin, ouvre Veille-Parc et connecte-toi. Dans **Associer un client**, note l'adresse IP admin, copie le code d'association et note le **code de contrôle** sous **Rapports chiffrés**.
2. Sur le PC Windows à superviser, télécharge `Veille-Parc-Client.exe` depuis la [version latest](https://github.com/llenn-4726/Veille-Parc-Windows/releases/tag/latest) et double-clique dessus. Aucun droit administrateur n'est nécessaire.
3. Saisis l'adresse IP admin, le code d'association et le code de contrôle, puis clique sur **Enregistrer et démarrer**.

Le programme se copie dans `%LOCALAPPDATA%\Veille-Parc`, démarre l'agent en arrière-plan (sans fenêtre) et l'ajoute au démarrage de la session Windows (`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`). Après un redémarrage, il reprend sans redemander la configuration. La fenêtre est en français quand Windows est en français, en anglais sinon.

Le fichier n'est pas signé. Si Windows SmartScreen affiche *Windows a protégé votre ordinateur*, clique sur **Informations complémentaires**, puis **Exécuter quand même**.

## Modifier ou désinstaller

Double-clique de nouveau sur `Veille-Parc-Client.exe` (ou sur `%LOCALAPPDATA%\Veille-Parc\veille-parc-client.exe`). La fenêtre affiche l'état de l'agent : **Connecté** (rapports chiffrés ou en HTTP simple), ou l'erreur (ordinateur admin injoignable, code refusé, certificat inattendu…). Modifie l'adresse ou le code et clique sur **Enregistrer et démarrer** : l'agent en cours applique la nouvelle configuration au rapport suivant.

**Désinstaller** retire l'entrée de démarrage et la configuration ; l'agent s'arrête tout seul en moins de 5 secondes. Tu peux ensuite supprimer le dossier `%LOCALAPPDATA%\Veille-Parc`.

Un seul agent tourne par session. Après 15 secondes sans rapport, le PC apparaît hors ligne dans la console.

## Sécurité réseau

Le client envoie ses rapports en HTTPS sur le port TCP 38742 de l'ordinateur admin, avec le code d'association. La console utilise son propre certificat, que le client épingle par son empreinte SHA-256 :

- Avec le code de contrôle (16 caractères affichés dans **Associer un client → Rapports chiffrés**), le client n'accepte qu'un certificat dont l'empreinte commence par ce code.
- Sans lui, le client fait confiance au premier certificat reçu, puis le garde, comme SSH.

Ensuite, tout autre certificat est refusé : le client arrête l'envoi et affiche l'erreur au lieu de donner le code d'association à un autre ordinateur. Si Veille-Parc a été réinstallé sur l'ordinateur admin, saisis son nouveau code de contrôle et clique sur **Enregistrer et démarrer**. Changer l'adresse admin ou le code de contrôle épingle aussi le certificat de nouveau.

Les consoles antérieures à 0.4 n'ont pas de point d'accès HTTPS pour les rapports. Tant qu'aucun certificat n'est épinglé, le client passe alors en HTTP simple sur le port 38741, et la fenêtre l'indique. Un client épinglé ne repasse jamais en HTTP simple. Dans la console, **Refuser les rapports en HTTP clair** rend le HTTPS obligatoire.

Autorise les ports 38742 (et 38741 pour les anciens clients) uniquement depuis le réseau local de confiance. Si l'ordinateur admin est sous Windows, ces commandes PowerShell (en administrateur) les autorisent depuis le sous-réseau local seulement :

```powershell
New-NetFirewallRule -DisplayName "Veille-Parc HTTPS" -Direction Inbound -Protocol TCP -LocalPort 38742 -RemoteAddress LocalSubnet -Action Allow
New-NetFirewallRule -DisplayName "Veille-Parc" -Direction Inbound -Protocol TCP -LocalPort 38741 -RemoteAddress LocalSubnet -Action Allow
```

N'expose pas ces ports à Internet ni à un réseau public.

## Compiler depuis les sources

Sous Windows, avec Rust (`rustup`) et les Microsoft C++ Build Tools :

```powershell
cargo build --release --manifest-path client-windows/Cargo.toml
```

Le programme est `client-windows\target\release\veille-parc-client.exe`. `cargo test` lance les tests. La fenêtre utilise egui : le code compile aussi sous Linux pour le développement ; l'inscription au démarrage n'existe que sous Windows.
