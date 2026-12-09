# ios-avance

Projet M2 « L'iPhone, équipement de sécurité » : l'agent macOS verrouille le Mac quand l'iPhone appairé s'éloigne.
Le pire cas visé est un verrouillage manqué, jamais un déverrouillage.

## Structure

| Dossier | Contenu |
|---|---|
| `Avance.xcodeproj` | Projet Xcode : app iOS `Avance` + agent macOS `AvanceAgent`, liés au package local |
| `AvanceCore/` | Package Swift partagé : trames, QR, handshake, canal AES-GCM, présence, clés, fragmentation BLE. Tests XCTest |
| `Apps/iOS/` | App iOS : périphérique BLE en arrière-plan, scan du QR, Face ID, réponse aux défis, désappairage |
| `Apps/macOS/` | Agent macOS (barre de menus) : central BLE, défi toutes les 2 s, verrouillage, contrôles des réglages, QR, pause |
| `Apps/macOS/LaunchAgent/` + `scripts/` | LaunchAgent utilisateur avec relance automatique (D3) |
| `project.yml` | Secours XcodeGen si le `.xcodeproj` ne s'ouvre pas |
| `docs/journal-prompts/` | Journal des prompts IA (livrable obligatoire) |

## Ouvrir et lancer dans Xcode

Xcode 16 ou plus récent (le projet utilise les dossiers synchronisés).

1. Ouvrir `Avance.xcodeproj`.
2. Pour chaque cible (`Avance` et `AvanceAgent`), onglet **Signing & Capabilities** : choisir votre équipe (compte Apple gratuit) et **changer le Bundle Identifier** (ex. `fr.m2.avance.ios.<prenom>`), car un identifiant ne peut appartenir qu'à un compte.
3. **iPhone** : schéma `Avance`, destination votre iPhone branché, ⌘R. Au premier lancement : Réglages > Général > VPN et gestion de l'appareil > faire confiance au développeur. L'app expire au bout de 7 jours (compte gratuit).
4. **Mac** : schéma `AvanceAgent`, destination `My Mac`, ⌘R. L'icône apparaît dans la barre de menus.
5. Appairage : menu de l'agent > « Appairer un iPhone… », puis dans l'app iOS « Scanner le QR du Mac » (Face ID).

Tests du package : `File > Open…` sur `AvanceCore/Package.swift`, puis ⌘U (ou `swift test --package-path AvanceCore`).

Réglage indispensable sur le Mac : Réglages Système > Écran verrouillé > « Exiger le mot de passe après la mise en veille de l'écran » = **Immédiatement**. L'agent affiche une alerte sinon (D6).

### Relance automatique de l'agent (D3)

Copier `AvanceAgent.app` dans `/Applications` (Product > Show Build Folder in Finder, ou Archive), puis `./scripts/install-launchagent.sh`.

## Protocole en bref

1. **Appairage** : le Mac affiche un QR (clé publique du Mac + secret de 32 octets valable 60 s, une fois). L'iPhone le scanne après Face ID.
2. **Handshake** à chaque connexion BLE : ECDH P-256 éphémère, transcript signé par les deux clés d'identité (Secure Enclave), HKDF-SHA256, une clé AES-256 par sens. Au premier appairage, l'iPhone prouve en plus qu'il a vu le QR (HMAC avec le secret) et envoie sa clé Face ID.
3. **Présence** : toutes les 2 s le Mac envoie un défi aléatoire chiffré, l'iPhone renvoie l'écho chiffré en moins de 1 s. 2 défis manqués : Doute. 10 s de Doute : verrouillage (`pmset displaysleepnow`), vérifié après coup. 3 réponses : retour à Présent.
4. **Désappairage** : signé par la clé Face ID de l'iPhone (biometryCurrentSet), lié à la session en cours. Côté Mac, le désappairage local et la pause de 30 min exigent le mot de passe macOS.

## État (J3)

| Module | Fichier | Menaces | Tests |
|---|---|---|---|
| Format des trames | `WireFormat.swift` | E6 | Écrits, verts (16) |
| QR et expiration | `Clock.swift`, `Pairing.swift` | I6, S4 | Écrits (15) |
| Handshake + HKDF | `Handshake.swift` | S2, S4 | À écrire |
| Canal AES-GCM + anti-rejeu | `SecureChannel.swift` | T1, T2 | À écrire |
| Présence + défis | `Presence.swift` | S1, D4, E7 | À écrire |
| Fragmentation BLE | `Fragmentation.swift` | E6 | À écrire |
| Clés Secure Enclave + Keychain | `KeyStorage.swift` | I5, E1 | Revue + manuel |
| App iOS | `Apps/iOS` | S2, I1, I3, E1 | Manuel |
| Agent macOS | `Apps/macOS` | D1, D3, D4, D6, E2, E4, E5, S5 | Manuel + revue |

## Règles

- `main` protégée, tout passe par une PR, une branche par tâche (`lot1/format-trames`).
- L'ID de menace dans chaque message de commit : `Ajoute la validation des trames [E6]`.
- AvanceCore : 2 approbations dont l'architecte sécurité. Apps : 1 approbation.
- Aucune dépendance externe : seulement Foundation, CryptoKit, CoreBluetooth, LocalAuthentication, AVFoundation, Security, SwiftUI.
