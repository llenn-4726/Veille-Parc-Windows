# Client Veille-Parc pour Windows

*[English version](README.md)*

Le client lit les ressources du PC et envoie un rapport à la console admin toutes les 5 secondes : processeur, RAM, volumes, état du réseau, IP/masque/MAC et durée de fonctionnement. Chaque rapport indique aussi le type et la version du client (`windows`, 0.4.0), pour que la console signale les clients obsolètes. Il ne collecte ni fichiers, ni processus, ni mots de passe, et il ne scanne pas le réseau. Il utilise le même protocole que le client Linux.

## Installation

1. Sur l'ordinateur admin, ouvre Veille-Parc et connecte-toi. Dans **Associer un client**, note l'adresse IP admin et copie le code d'association.
2. Sur le PC Windows à superviser, télécharge `Veille-Parc-Client.exe` depuis la [version latest](https://github.com/llenn-4726/Veille-Parc-Windows/releases/tag/latest) et double-clique dessus. Aucun droit administrateur n'est nécessaire.
3. Saisis l'adresse IP admin et le code d'association, puis clique sur **Enregistrer et démarrer**.

Le programme se copie dans `%LOCALAPPDATA%\Veille-Parc`, démarre l'agent en arrière-plan (sans fenêtre) et l'ajoute au démarrage de la session Windows (`HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run`). Après un redémarrage, il reprend sans redemander la configuration. La fenêtre est en français quand Windows est en français, en anglais sinon.

Le fichier n'est pas signé. Si Windows SmartScreen affiche *Windows a protégé votre ordinateur*, clique sur **Informations complémentaires**, puis **Exécuter quand même**.

## Modifier ou désinstaller

Double-clique de nouveau sur `Veille-Parc-Client.exe` (ou sur `%LOCALAPPDATA%\Veille-Parc\veille-parc-client.exe`). La fenêtre affiche l'état de l'agent : **Connecté**, ou l'erreur (ordinateur admin injoignable, code refusé…). Modifie l'adresse ou le code et clique sur **Enregistrer et démarrer** : l'agent en cours applique la nouvelle configuration au rapport suivant.

**Désinstaller** retire l'entrée de démarrage et la configuration ; l'agent s'arrête tout seul en moins de 5 secondes. Tu peux ensuite supprimer le dossier `%LOCALAPPDATA%\Veille-Parc`.

Un seul agent tourne par session. Après 15 secondes sans rapport, le PC apparaît hors ligne dans la console.

## Sécurité réseau

La console admin écoute sur le port TCP 38741 et exige le code d'association. Autorise ce port uniquement depuis le réseau local de confiance. Si l'ordinateur admin est sous Windows, cette commande PowerShell (en administrateur) l'autorise depuis le sous-réseau local seulement :

```powershell
New-NetFirewallRule -DisplayName "Veille-Parc" -Direction Inbound -Protocol TCP -LocalPort 38741 -RemoteAddress LocalSubnet -Action Allow
```

Les rapports passent en HTTP simple : n'expose pas ce port à Internet ni à un réseau public.

## Compiler depuis les sources

Sous Windows, avec Rust (`rustup`) et les Microsoft C++ Build Tools :

```powershell
cargo build --release --manifest-path client-windows/Cargo.toml
```

Le programme est `client-windows\target\release\veille-parc-client.exe`. `cargo test` lance les tests. La fenêtre utilise egui : le code compile aussi sous Linux pour le développement ; l'inscription au démarrage n'existe que sous Windows.
