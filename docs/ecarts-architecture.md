# Écarts entre le dossier (J1, J2) et le code du MVP

## Signature et horodatage
Le sujet prévoit des messages signés et horodatés. La poignée de main est signée avec les clés d'identité (ECDSA P-256). Les messages suivants ne sont pas signés un par un : ils sont chiffrés et authentifiés par AES-256-GCM avec des clés propres à la session. Ils ne portent pas d'horodatage : un compteur strictement croissant refuse les rejeux, et chaque défi aléatoire doit recevoir sa réponse en moins de 1 s.

## Pause (R1, D1)
J1 et J2 prévoient une pause signée par la clé Face ID. Le code demande l'authentification du Mac (mot de passe ou Touch ID), pour 30 min au plus. La pause n'a donc pas de signature vérifiable et l'iPhone n'est pas notifié.

## Confirmation à l'appairage (S4)
J2 prévoit une confirmation HMAC des deux côtés. Seul l'iPhone l'envoie. Le Mac est authentifié par sa signature, vérifiée avec la clé publique lue dans le QR.

## Menaces S1 et S3
S1 : signature à chaque poignée de main, puis réponse aux défis chiffrée dans la session. Pas de signature à chaque défi.
S3 : la détection de mouvement est retirée. Il reste le délai de réponse et le RSSI. Le relais reste un risque assumé.

## Autres points
- L'en-tête complet des trames est authentifié, ce qui est plus large que prévu en J2.
- Le renouvellement des clés toutes les 15 min est reporté après le MVP.
- L'effacement en mémoire des clés temporaires n'est pas garanti par Swift.

Rédigé avec l'aide de Claude, relu par Hajar KHETTOU.
