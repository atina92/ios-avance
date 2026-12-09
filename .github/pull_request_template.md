## Menaces visées

<!-- IDs du dossier STRIDE, ex. T2, E6. -->

## Ce que fait la PR

## Tests ajoutés

<!-- Nom des tests et ID de menace couvert. -->

## Journal des prompts

<!-- Lien vers l'entrée dans docs/journal-prompts/ (obligatoire si une IA a servi). -->

## Pièges IA vérifiés par le relecteur

- [ ] Aucun secret en dur (clé, jeton, mot de passe)
- [ ] Aucune crypto obsolète ou maison (seulement CryptoKit : P-256, HKDF-SHA256, AES-GCM)
- [ ] Toute entrée externe est validée (taille, type) avant usage
- [ ] Aucun log bavard (pas de clé, défi, secret ni contenu déchiffré dans les logs) [I3]
- [ ] Aucune dépendance ajoutée
- [ ] Aucun chemin de code ne déverrouille le Mac [E2]

## Revue exigée

- AvanceCore (crypto, protocole) : 2 approbations dont l'architecte sécurité
- Apps iOS et macOS : 1 approbation
