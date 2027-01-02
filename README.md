# Authentification d’une instance Lumaris

Ce Worker vérifie les identifiants de l’instance et délivre les sessions élève et parent. Les identifiants du compte, le mot de passe parent et les paramètres Turnstile et application se configurent dans le coffre de secrets du compte cible, selon les bindings de `wrangler.jsonc`. Choisir deux mots de passe distincts pour les deux rôles.

Le Worker de mise à jour crée le secret privé `JWT_SECRET_KEY` sur ce service lors de la migration. Pour une installation indépendante, fournir un secret aléatoire propre au compte dans les secrets du Worker. Aucune valeur ne doit être publiée dans le dépôt ou le navigateur.

Appliquer la migration SQLite du Durable Object `SessionRegistry` et vérifier la liaison `AUTH_STATE`. Déployer avec la version correspondante de `main-client-worker`. Prévoir une nouvelle connexion des utilisateurs après la migration. Le renouvellement est limité à 30 jours à partir de la connexion initiale. Un changement de réseau ne doit pas obliger à se reconnecter.

Les tests locaux utilisent Miniflare. Le test d’intégration complet nécessite le dépôt voisin `main-client-worker`.

L’état des connexions, les limites d’intégration Google/Apple/GitHub/passkeys et l’analyse cryptographique sont consignés dans [`IDENTITY-SECURITY-AUDIT.md`](./IDENTITY-SECURITY-AUDIT.md).
