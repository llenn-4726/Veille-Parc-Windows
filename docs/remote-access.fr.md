# Accès distant pour l'application téléphone

*[English version](remote-access.md)*

Ce document décrit comment l'application Android Veille-Parc joint la console, ce qui protège cet accès, et comment l'utiliser hors du réseau local. Il liste aussi les prochaines étapes prévues.

La console d'administration n'est jamais joignable par le réseau : c'est une fenêtre de bureau. Seuls deux petits points d'accès écoutent sur le réseau, et le téléphone ne peut que lire à travers eux.

## Points d'accès

| Port | Protocole | Routes | Servi depuis |
|---|---|---|---|
| `38741` | HTTP (non chiffré) | `POST /api/report` (code d'association), `GET /api/mobile/overview` (code d'accès téléphone) | Rapports : toute adresse que le pare-feu laisse passer. Vue du parc : réseau local et VPN uniquement. |
| `38742` | HTTPS (TLS 1.2 et 1.3) | `GET /api/mobile/overview` uniquement | Réseau local et VPN. Autres réseaux seulement si **Autoriser les téléphones hors du réseau local** est activé. |

Le point d'accès HTTPS démarre avec la console. S'il ne peut pas démarrer (par exemple si le port `38742` est déjà utilisé), la console fonctionne comme avant et la page **Associer un client** l'indique.

## Règles réseau pour la vue du parc

La console regarde l'adresse d'origine de chaque requête avant de vérifier le code d'accès.

| Adresse d'origine | Accès distant désactivé (par défaut) | Accès distant activé |
|---|---|---|
| Réseau local ou VPN | HTTP et HTTPS servis | HTTP et HTTPS servis |
| Toute autre adresse | `403 {"error":"lan-only"}` sur les deux ports | HTTPS servi ; HTTP reçoit `403 {"error":"https-required"}` |

« Réseau local ou VPN » signifie :

- IPv4 : `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, boucle locale `127.0.0.0/8`, lien local `169.254.0.0/16`, et `100.64.0.0/10`, utilisé par Tailscale et d'autres VPN. Certains fournisseurs d'accès utilisent aussi `100.64.0.0/10` derrière un NAT d'opérateur ; le code d'accès reste exigé.
- IPv6 : boucle locale `::1`, adresses locales uniques `fc00::/7`, lien local `fe80::/10`, et adresses IPv4 mappées des plages ci-dessus.

Une adresse refusée reçoit sa réponse avant toute vérification du code. Les codes envoyés depuis l'extérieur ne sont donc jamais testés et ne remplissent pas le journal d'activité.

Ne place pas de reverse proxy devant la console dans cette version. Derrière un proxy sur le même ordinateur, toutes les requêtes viendraient de l'adresse du proxy, et la console les traiterait toutes comme locales.

## Certificat et épinglage

Au premier démarrage, la console crée un certificat ECDSA P-256 auto-signé. Elle le conserve dans son dossier de configuration sous `mobile-tls-cert.pem` et `mobile-tls-key.pem` ; sous Linux, seul le propriétaire peut lire ces fichiers. La page **Associer un client** affiche l'empreinte SHA-256 du certificat.

Un réseau d'établissement ou de bureau n'a en général ni nom de domaine ni autorité de certification pour cet ordinateur. Le téléphone épingle donc le certificat au lieu de faire confiance à une autorité :

1. À la première connexion HTTPS, l'appli affiche l'empreinte reçue.
2. L'utilisateur vérifie qu'elle correspond à celle de la console, puis l'accepte.
3. L'appli conserve cette empreinte et refuse ensuite tout autre certificat, même signé par une autorité publique.

Pour remplacer le certificat, ferme la console, supprime les deux fichiers et relance-la. Chaque téléphone refuse alors le nouveau certificat tant que son utilisateur n'a pas accepté la nouvelle empreinte : c'est le comportement attendu.

La couche TLS est [rustls](https://github.com/rustls/rustls) 0.23 avec le fournisseur cryptographique *ring* et les réglages sûrs par défaut de rustls : TLS 1.2 et 1.3 uniquement, suites de chiffrement à confidentialité persistante uniquement. rustls 0.23.48 marque *ring* comme obsolète parce qu'il n'offre pas d'échange de clés post-quantique. Il reste maintenu ; voir [Prochaines étapes](#prochaines-étapes).

## Authentification

- **Code d'accès téléphone :** environ 150 bits aléatoires, distinct du code d'association. Il est comparé en temps constant.
- **Échecs :** chaque code refusé est inscrit au journal d'activité. Cinq codes refusés en une minute depuis la même adresse déclenchent une alerte de sécurité sur les canaux de notification.
- **Nouvelles connexions :** un téléphone qui se connecte, ou qui interroge de nouveau après dix minutes de silence, est inscrit au journal avec son adresse.
- **Révocation :** **Nouveau code** révoque le code sur tous les téléphones à la fois, et **Désactiver l'accès téléphone** ferme les deux points d'accès aux téléphones.
- **Lecture seule :** aucun point d'accès ne permet à un téléphone de modifier quoi que ce soit. Le point d'accès HTTPS n'accepte pas encore les rapports.

## Installations recommandées

1. **Réseau local uniquement (par défaut).** Rien à faire. Configure le pare-feu pour que seul le réseau local de confiance atteigne les ports `38741` et `38742`.
2. **Depuis l'extérieur, par un VPN (recommandé).** Installe WireGuard ou Tailscale sur l'ordinateur de la console et sur le téléphone. Le téléphone reçoit alors une adresse VPN considérée comme locale : l'accès distant peut rester désactivé. Utilise quand même l'adresse HTTPS, pour que l'appli épingle le certificat.
3. **Depuis l'extérieur, en ouvrant un port (en dernier recours).** Active **Autoriser les téléphones hors du réseau local**. Sur la box, redirige uniquement le port TCP `38742`, jamais `38741`. Saisis `https://<adresse publique ou nom DNS dynamique>:38742` dans l'appli. Le point d'accès est alors exposé aux scans de tout Internet, et seuls le code d'accès et le TLS le protègent. Surveille le journal d'activité, et désactive l'option quand elle ne sert plus.

## Modèle de menace

La vue du parc contient des noms d'ordinateurs, des adresses IP et MAC, des mesures, des incidents et des fiches d'inventaire. Les fiches d'inventaire peuvent nommer les responsables d'un ordinateur : traite la vue du parc comme des données personnelles.

| Menace | Protection dans cette version |
|---|---|
| Quelqu'un écoute le Wi-Fi ou Internet | TLS sur le port `38742`. Le HTTP simple est refusé hors du réseau local. |
| Une fausse console intercepte le téléphone | Épinglage du certificat dans l'appli. |
| Le code d'accès est deviné | Code aléatoire long. Les codes venant de réseaux refusés ne sont même pas vérifiés. Les échecs sont journalisés et déclenchent des alertes. |
| Un téléphone est perdu | **Nouveau code** le révoque, mais aussi tous les autres téléphones (voir les limites ci-dessous). |
| Un client ouvre beaucoup de connexions lentes | 64 connexions simultanées au plus. L'en-tête de requête est limité à 8 Kio et doit arriver en 15 secondes. |
| Un téléphone modifie le parc | Impossible : le point d'accès est en lecture seule. |

## Limites de cette version

- Tous les téléphones partagent un seul code d'accès.
- Les rapports des ordinateurs passent toujours en HTTP simple sur le port `38741`.
- Le port `38741` est servi par tiny_http, dont l'option TLS repose sur une ancienne version de rustls qui n'est plus maintenue. C'est pourquoi le point d'accès HTTPS est un serveur séparé.
- Les échecs répétés déclenchent des alertes mais ne bloquent pas l'adresse.
- Pas d'échange de clés post-quantique (le fournisseur *ring* n'en propose pas).
- Chaque interrogation ouvre une nouvelle connexion TLS. C'est sans conséquence au rythme d'interrogation de l'appli.

## Prochaines étapes

1. **Un accès par téléphone :** association par QR code contenant l'adresse, l'empreinte et un code à usage unique. Chaque téléphone reçoit alors son propre jeton, stocké haché, avec un nom, une date d'expiration et sa dernière utilisation, et révocable seul depuis la console.
2. **Rapports en TLS :** déplacer `POST /api/report` vers le point d'accès HTTPS, avec épinglage du certificat par les clients. Le HTTP simple pourra alors être coupé.
3. **Un seul serveur maintenu pour les deux ports :** remplacer tiny_http par hyper et rustls.
4. **Blocage temporaire** d'une adresse après des échecs répétés.
5. **Échange de clés post-quantique :** passer au fournisseur aws-lc-rs quand la compilation Windows pourra inclure sa chaîne d'outils C (cmake, NASM).
6. **Mode relais :** la console se connecte vers un relais, pour qu'aucun port entrant ne soit à ouvrir.

## Référence de l'API

```
GET https://<adresse>:38742/api/mobile/overview
Authorization: Bearer <code d'accès téléphone>
```

| Statut | Corps | Signification |
|---|---|---|
| `200` | JSON de la vue du parc | Même JSON que sur le port `38741` (voir le README). |
| `401` | `{"error":"unauthorized"}` | Mauvais code d'accès. |
| `403` | `{"error":"disabled"}` | L'accès téléphone est désactivé. |
| `403` | `{"error":"lan-only"}` | Requête hors du réseau local alors que l'accès distant est désactivé. |
| `403` | `{"error":"https-required"}` | Requête hors du réseau local en HTTP simple. |
| `404` | `{"error":"not-found"}` | Toute autre route. |
| `400` / `431` | `{"error":"bad-request"}` / `{"error":"request-too-large"}` | Requête malformée, ou en-tête de plus de 8 Kio. |

Les réponses portent `Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store` et `Connection: close`.
