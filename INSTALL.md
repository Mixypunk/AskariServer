# AskariServer — Guide d'installation TrueNAS SCALE Goldeye

---

## Vue d'ensemble

```
git push  →  GitHub Actions build  →  GHCR image  →  TrueNAS Custom App
```

---

Si Git demande un mot de passe : utilisez un Personal Access Token GitHub
(pas votre mot de passe). Créez-en un sur https://github.com/settings/tokens
avec la permission `repo` cochée.

### 1.2 Rendre l'image publique sur GHCR

Après que GitHub Actions ait terminé le build (~5 min) :

1. https://github.com/Mixypunk?tab=packages
2. Cliquer sur **askariserver**
3. **Package settings** → **Change visibility** → **Public**

---

## PARTIE 2 — Installer sur TrueNAS

### 2.1 Créer le dossier de données (SSH)

```bash
mkdir -p /mnt/Apps/askariserver
```

### 2.2 Générer une clé secrète (SSH)

```bash
openssl rand -hex 32
```

Copiez le résultat — vous en aurez besoin à l'étape suivante.

### 2.3 Créer l'app dans TrueNAS

1. **Apps** → **Discover Apps** → **Custom App** (bouton haut à droite)
2. Collez ce docker-compose dans le champ **Docker Compose** :

```yaml
services:
  askariserver:
    image: ghcr.io/mixypunk/askariserver:latest
    restart: unless-stopped
    ports:
      - "7777:7777"
    volumes:
      - /mnt/NAS/Media/Music:/music:ro
      - /mnt/Apps/askariserver:/data
    environment:
      SECRET_KEY: "REMPLACEZ-PAR-VOTRE-CLE-GENEREE"
      PORT: "7777"
      HOST: "0.0.0.0"
      MUSIC_DIRS: "/music"
      AUTO_SCAN_ON_START: "true"
      SCAN_INTERVAL_HOURS: "24"
      DATABASE_URL: "sqlite+aiosqlite:////data/askari.db"
      CACHE_DIR: "/data/cache"
      TRANSCODING_ENABLED: "true"
      FFMPEG_PATH: "ffmpeg"
      # Mode HTTPS recommandé : placer un reverse proxy TLS devant le port 7777.
      # Pour un réseau LAN isolé uniquement, passer ALLOW_INSECURE_HTTP à "true".
      ALLOW_INSECURE_HTTP: "false"
      # Proxy de confiance : laisser false sans reverse proxy. Si true, lister
      # les IP/CIDR du proxy dans TRUSTED_PROXIES.
      TRUST_PROXY_HEADERS: "false"
      TRUSTED_PROXIES: ""
      ALLOW_REGISTRATION: "false"
      MAX_USERS: "10"
      LYRICS_ON_SCAN: "true"
      LASTFM_API_KEY: ""
      LASTFM_API_SECRET: ""
      LASTFM_USERNAME: ""
      LASTFM_PASSWORD_HASH: ""
```

3. Remplacez `REMPLACEZ-PAR-VOTRE-CLE-GENEREE` par la clé de l'étape 2.2
4. Cliquer **Install**

> ⚠️ **Ne jamais mettre de secret dans un `docker-compose.yml` versionné.**
> Le dépôt GitHub est **public** : tout ce qui y est écrit est lisible par tous.
> Placez `SECRET_KEY`, `DATABASE_URL`, `DEEZER_ARL`, `SMTP_PASSWORD` et les clés
> Last.fm dans les **variables d'environnement de l'app TrueNAS** (ou dans un
> fichier `.env` non versionné), jamais dans le compose du dépôt.
> Un secret exposé doit être **révoqué puis remplacé**, pas seulement supprimé
> du fichier : il reste dans l'historique Git et dans les images déjà publiées.

### 2.4 Vérifier

Dans **Apps**, attendez que le statut passe à **Running**.

**Accès réseau (double mode explicite) :**

- **Recommandé — HTTPS** : placez un reverse proxy TLS (Nginx, Caddy, Traefik…)
  devant Askaria, puis accédez à `https://votre-domaine`. Définissez
  `TRUST_PROXY_HEADERS=true` et `TRUSTED_PROXIES=<IP ou CIDR du proxy>` (les
  en-têtes `X-Forwarded-*` des autres pairs sont ignorés). Le proxy doit
  **écraser** `X-Forwarded-For` et `X-Forwarded-Proto`.
- **LAN isolé — HTTP explicite** : sans reverse proxy TLS, l'accès HTTP hors
  loopback est refusé par défaut (`403`). Pour l'autoriser sur un réseau local
  de confiance, définissez explicitement `ALLOW_INSECURE_HTTP=true` puis
  accédez à `http://IP_DU_NAS:7777`. Les cookies ne sont pas `Secure` dans ce
  mode : à réserver à un LAN isolé.
- Le port `7777` n'accepte jamais les en-têtes de proxy Uvicorn par défaut :
  toute la logique de confiance est contrôlée par `TRUST_PROXY_HEADERS` et
  `TRUSTED_PROXIES`.
- Vérifiez l'accès : `https://votre-domaine/health` (ou
  `http://IP_DU_NAS:7777/health` uniquement avec `ALLOW_INSECURE_HTTP=true`).

---

## PARTIE 3 — Premier démarrage

### Créer le compte admin (SSH)

```bash
# Si le serveur local tourne avec ALLOW_INSECURE_HTTP=true (ou via HTTPS) :
curl -X POST http://localhost:7777/auth/setup \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "VOTRE_MOT_DE_PASSE"}'
```

> Le compte admin peut aussi être créé via l'interface d'installation ; les
> clients natifs utilisent `/auth/login` (Bearer) tandis que le lecteur web
> utilise `/auth/web/login` (cookies HttpOnly + rafraîchissement silencieux).

### Configurer l'app mobile AskaSound

Dans l'app → Paramètres → URL serveur :
```
https://votre-domaine          # recommandé (reverse proxy TLS)
http://IP_DU_NAS:7777          # uniquement si ALLOW_INSECURE_HTTP=true (LAN isolé)
```

---

## PARTIE 4 — Mises à jour

```bash
git add .
git commit -m "description du changement"
git push origin main
```

GitHub Actions reconstruit automatiquement l'image (~5 min), puis **redéployer
l'app sur TrueNAS** (voir ci-dessous).

### Pourquoi il n'y a pas de bouton « Update »

`askariserver` est une **custom app** (installée depuis un YAML) : TrueNAS n'a
aucune métadonnée de version pour ce type d'app, donc le bouton « Update » du
catalogue n'apparaît pas. **Il est inutile de supprimer l'app et de recoller le
YAML** : `app.redeploy` fait la même chose sans rien perdre.

> ⚠️ **Stop → Start ne télécharge PAS la nouvelle image.** Le pull policy par
> défaut est *« Only pull image if not present on host »* : le conteneur
> redémarre sur l'ancienne image locale. C'est la cause du fameux « j'ai poussé
> mais rien ne change ».

### Procédure correcte (SSH sur le NAS)

```bash
# 1. Redéployer l'app : stop → pull des images → restart
sudo midclt call app.redeploy askariaserver
```

Le volume musique (`/music`), le dossier `/data`, la base PostgreSQL, les
variables d'environnement et toutes les données sont **conservés**.

Nom exact de l'app si besoin :

```bash
sudo midclt call app.query \
  | python3 -c "import json,sys;print([a['name'] for a in json.load(sys.stdin)])"
```

Vérifier que la nouvelle version tourne :

```bash
curl http://IP_DU_NAS:7777/health
curl http://IP_DU_NAS:7777/auth/recover/status   # doit exposer request_cooldown_seconds
```

### Alternative : Pull Policy « Always »

Dans le YAML de l'app, sur le service :

```yaml
    image: ghcr.io/mixypunk/askariserver:latest
    pull_policy: always
```

(ou UI : *Pull Policy* → *Always pull image even if present on host*).
`Stop → Start` suffit alors, mais Docker revérifie le manifeste à **chaque**
démarrage et l'app redémarre plus lentement.

### Automatiser la mise à jour (facultatif)

**Tâches** → **Cron Jobs**, utilisateur `root`, commande :

```bash
midclt call app.redeploy askariaserver
```

Pour éviter un redémarrage inutile quand l'image n'a pas changé, comparer les
digests avant (script `/mnt/pool/scripts/askaria-update.sh`) :

```bash
#!/bin/bash
APP="askariaserver"; REPO="mixypunk/askariserver"; IMAGE="ghcr.io/$REPO:latest"
TOKEN=$(curl -fsSL "https://ghcr.io/token?scope=repository:$REPO:pull&service=ghcr.io" \
        | python3 -c "import json,sys;print(json.load(sys.stdin)['token'])")
REMOTE=$(curl -fsSI -H "Authorization: Bearer $TOKEN" \
        -H "Accept: application/vnd.oci.image.index.v1+json,application/vnd.docker.distribution.manifest.list.v2+json" \
        "https://ghcr.io/v2/$REPO/manifests/latest" \
        | tr -d '\r' | awk -F': ' 'tolower($1)=="docker-content-digest"{print $2}')
LOCAL=$(docker image inspect --format '{{index .RepoDigests 0}}' "$IMAGE" 2>/dev/null | sed 's/.*@//')
[ "$LOCAL" = "$REMOTE" ] && { echo "a jour ($REMOTE)"; exit 0; }
echo "nouvelle image $REMOTE -> redeploy"
midclt call app.redeploy "$APP"
```

> Le script suppose le paquet GHCR **public** (sinon ajouter un `docker login ghcr.io`).

---

## PARTIE 5 — Last.fm (optionnel)

Pour activer le scrobbling automatique :

1. Créez un compte API sur https://www.last.fm/api/account/create
2. Générez le hash MD5 de votre mot de passe Last.fm :
   ```bash
   echo -n "votre_mot_de_passe_lastfm" | md5sum
   ```
3. Modifiez le docker-compose dans TrueNAS → remplissez les 4 variables Last.fm
4. **Stop** → **Start**

---

## PARTIE 6 — Fichiers LRC (paroles synchronisées)

Placez vos fichiers `.lrc` dans le même dossier que vos fichiers audio,
avec le même nom de fichier :

```
/mnt/NAS/Media/Music/
├── PLK - Nouvelles.mp3
├── PLK - Nouvelles.lrc   ← detecte automatiquement
```

Puis lancez un scan incrémental depuis le panel Admin du lecteur web.

---

## PARTIE 7 — Récupération de compte (mot de passe / nom d'utilisateur)

Sans configuration supplémentaire, un utilisateur qui oublie son mot de passe
ou son nom d'utilisateur ne peut plus se connecter. Askaria propose deux
solutions :

### A. Récupération en libre-service par email (recommandé)

Renseignez les variables SMTP dans l'environnement du conteneur
(`docker-compose.yml` ou variables TrueNAS) :

```yaml
SMTP_HOST: "smtp.exemple.fr"
SMTP_PORT: "587"          # 587 = STARTTLS, 465 = SSL
SMTP_USER: "no-reply@exemple.fr"
SMTP_PASSWORD: "mot-de-passe-smtp"
SMTP_FROM: "Askaria <no-reply@exemple.fr>"
SMTP_STARTTLS: "true"
SMTP_SSL: "false"
```

Exemples de fournisseurs : Brevo, OVH, Infomaniak, Mailgun (SMTP), Gmail
(mot de passe d'application). Évitez d'utiliser votre boîte personnelle :
créez une adresse dédiée.

Dans l'app mobile : **Connexion → Identifiants oubliés ?**.
L'utilisateur saisit l'email de son compte et reçoit :

- son **nom d'utilisateur** ;
- un **code à 6 chiffres** valable 15 minutes.

Il choisit ensuite un nouveau mot de passe. En cas de succès, il est
directement connecté et **toutes ses anciennes sessions sont révoquées**.

Garanties de sécurité :

- réponse toujours identique → impossible de deviner quels comptes existent ;
- code généré cryptographiquement, stocké **haché** en base ;
- usage unique, 5 tentatives maximum, expiration courte ;
- limitation par IP et par compte (anti-spam / anti-bruteforce) ;
- le mot de passe n'est jamais envoyé par email ;
- `users.token_version` invalide les JWT existants, même avec plusieurs
  workers uvicorn.

> Si `SMTP_HOST` est vide, l'app affiche un message invitant à contacter
> l'administrateur ; la récupération par email est simplement désactivée.

### B. Réinitialisation par l'administrateur (secours)

Pour un compte sans email, ou si le SMTP n'est pas configuré :

```bash
docker compose exec askariserver python -m app.cli reset-password <username>
```

Le mot de passe est demandé de façon interactive (jamais dans l'historique
shell) et toutes les sessions du compte sont révoquées.

Depuis une **session de console admin** (cookie posé après la combinaison + la
MFA, voir plus bas), on peut aussi utiliser :

```
POST /auth/admin/reset-password
{"username": "<username ou email>", "new_password": "..."}
```

> Cette route refuse désormais tout simple jeton `access` (et donc l'app PC) :
> elle répond 404 sans session de console.

### Panneau d'administration web (combinaison secrète + MFA)

L'administration est **exclusivement web**, via `/admin`. L'URL `/admin`
n'affiche rien sans session de console : un visiteur non autorisé reçoit un
**404 générique**, identique à un chemin inexistant (aucun écran de connexion
admin n'est exposé, aucune route n'est énumérable). Le tableau de bord est
verrouillé par **deux facteurs vérifiés côté serveur** :

1. **Combinaison secrète** : elle n'est jamais stockée en clair. Le serveur ne
   conserve que son hash PBKDF2-HMAC-SHA256 dans `ADMIN_UNLOCK_HASH`. Elle ne
   fonctionne que pour un compte de rôle `admin` : avec un compte `user`, la
   requête ne produit aucun effet (réponse 404 générique).
2. **MFA TOTP** : après la combinaison, un code à 6 chiffres (Google
   Authenticator, Aegis, Microsoft Authenticator…) est exigé. Au premier
   déverrouillage, le panneau affiche un **QR code** (et le secret en secours) ;
   les fois suivantes, seul le code est demandé. Le secret TOTP est dérivé de
   `SECRET_KEY` et d'une graine aléatoire : il n'est pas stocké en clair en base.
   Il fait 32 caractères Base32 (20 octets), la longueur standard acceptée par
   toutes les applications d'authentification.

Choisir sa propre combinaison (recommandé). Dans la CLI, tape-la sous forme
**texte**, par exemple `Ctrl+Alt+1476` ; dans le panneau web, tu appuieras
physiquement sur ces touches (voir plus bas) :

```bash
docker compose exec askariserver python -m app.cli hash-unlock
```

Pour générer à la place une combinaison aléatoire longue :

```bash
docker compose exec askariserver python -m app.cli hash-unlock --generate
```

Copier la ligne `ADMIN_UNLOCK_HASH='...'` dans `.env` (ou les variables
d'environnement du conteneur), **en conservant les guillemets simples** : les
`$` du hash ne doivent pas être interprétés par Docker Compose. Puis
redémarrer.

Pour ouvrir le panneau :

1. Connecte-toi au **lecteur web** (`/`) avec un compte `admin`.
2. Clique sur **Administration** (menu latéral ou barre du lecteur).
3. Dans la fenêtre « Accès administrateur », une zone « Combinaison » attend le
   raccourci : maintiens **Ctrl+Alt** enfoncés puis tape ta suite (ex. `1 4 7 6`).
   La combinaison est normalisée côté serveur (`Ctrl + Alt + 1476` =
   `ctrl+alt+1476`). Retour arrière pour corriger, Échap pour effacer.
4. Saisis le code TOTP. Le serveur pose alors un cookie **HttpOnly**
   `askaria_admin_console` (invisible pour le JavaScript) et le navigateur
   ouvre `/admin`.

Sans ce cookie, `/admin` et toutes les routes d'administration renvoient 404.
`/static/admin.html`, `/docs` et `/openapi.json` sont volontairement
inaccessibles pour empêcher la découverte des routes. L'application PC
n'expose plus aucun écran d'administration.

En cas de perte de l'application d'authentification, réinitialiser la MFA d'un
admin (toutes ses sessions sont révoquées) :

```bash
docker compose exec askariserver python -m app.cli reset-mfa <username>
```

La session de console délivrée après la MFA expire au bout de 8 h
(`ADMIN_CONSOLE_TTL_MINUTES`) ou à la déconnexion. Un compte `user` ne voit pas
l'onglet **Administration** et, s'il tente les routes admin, reçoit 404.

### Migration de base de données

Les fonctionnalités ajoutent `users.token_version`, `users.mfa_seed`,
`users.mfa_enabled` et la table `password_reset_codes`. **Le serveur crée
automatiquement ce qui manque au démarrage**, y compris sur une base existante :
un simple redémarrage du conteneur suffit.

Pour un environnement de développement disposant du dépôt complet, vous
pouvez aussi lancer :

```bash
alembic upgrade head
```

> La migration `003_require_email` doit avoir été appliquée avant `004`.

---

## Variables d'environnement

| Variable | Défaut | Description |
|---|---|---|
| `SECRET_KEY` | — | Clé JWT (obligatoire ; `ALLOW_INSECURE_DEV=true` uniquement en dev local) |
| `ALLOW_INSECURE_DEV` | `false` | Accepte `SECRET_KEY` par défaut (dev local uniquement) |
| `ALLOW_INSECURE_HTTP` | `false` | Autorise HTTP hors loopback (LAN isolé uniquement) |
| `TRUST_PROXY_HEADERS` | `false` | Accepte `X-Forwarded-*` uniquement depuis `TRUSTED_PROXIES` |
| `TRUSTED_PROXIES` | — | Liste IP/CIDR des reverse proxies de confiance (séparés par virgules) |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `15` | Durée du jeton d'accès (cookie/Bearer) |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `30` | Durée du jeton de rafraîchissement |
| `STREAM_TOKEN_EXPIRE_MINUTES` | `15` | Durée du jeton média dédié (`?token=` sur routes média uniquement) |
| `MUSIC_DIRS` | `/music` | Dossier(s) musique, séparés par `:` |
| `PORT` | `7777` | Port d'écoute |
| `AUTO_SCAN_ON_START` | `true` | Scan au démarrage |
| `SCAN_INTERVAL_HOURS` | `24` | Re-scan automatique |
| `TRANSCODING_ENABLED` | `true` | Transcoding ffmpeg |
| `LYRICS_ON_SCAN` | `true` | Télécharger paroles au scan |
| `ALLOW_REGISTRATION` | `false` | Inscription libre |
| `MAX_USERS` | `10` | Limite utilisateurs |
| `SMTP_HOST` | — | Serveur SMTP (vide = récupération désactivée) |
| `SMTP_PORT` | `587` | Port SMTP (587 STARTTLS, 465 SSL) |
| `SMTP_USER` | — | Identifiant SMTP |
| `SMTP_PASSWORD` | — | Mot de passe SMTP |
| `SMTP_FROM` | — | Expéditeur, ex. `Askaria <no-reply@ex.fr>` |
| `RECOVERY_CODE_TTL_MINUTES` | `15` | Durée de validité du code |
| `RECOVERY_MIN_PASSWORD_LENGTH` | `8` | Longueur minimale du nouveau mot de passe |
| `ADMIN_UNLOCK_HASH` | — | Hash PBKDF2 de la combinaison admin (vide = verrouillé) |
| `ADMIN_UNLOCK_MAX_ATTEMPTS` | `5` | Tentatives admin/MFA par fenêtre |
| `ADMIN_UNLOCK_WINDOW_SECONDS` | `300` | Fenêtre du rate-limit admin |
| `ADMIN_MFA_CHALLENGE_TTL_MINUTES` | `5` | Durée du challenge MFA |
| `ADMIN_CONSOLE_TTL_MINUTES` | `480` | Durée de la session de console admin |
| `ADMIN_MFA_ISSUER` | `Askaria` | Nom affiché dans l'application TOTP |
| `LASTFM_API_KEY` | — | API Key Last.fm |
| `LASTFM_API_SECRET` | — | Secret Last.fm |
| `LASTFM_USERNAME` | — | Pseudo Last.fm |
| `LASTFM_PASSWORD_HASH` | — | MD5 du mot de passe Last.fm |

---

## Dépannage

**L'image ne se télécharge pas**
→ Vérifiez que le package GHCR est Public (étape 1.2)
→ Vérifiez que le build GitHub Actions est vert

**Le container s'arrête au démarrage**
→ Apps → askariserver → Logs
→ Cause fréquente : SECRET_KEY manquante ou /data inaccessible
→ Si erreur "table already exists" : supprimez /mnt/Apps/askariserver/askari.db

**Aucun titre trouvé**
→ Vérifiez le chemin de la musique (sensible à la casse : Music ≠ music)
→ Vérifiez les permissions : chmod -R 755 /mnt/NAS/Media/Music

**Port déjà utilisé**
→ Changez "7777:7777" en "7778:7777" dans le docker-compose

**Pas de paroles**
→ Placez les .lrc à côté des fichiers audio
→ Lancez un scan incrémental depuis Admin → Bibliothèque

---

Issues : https://github.com/Mixypunk/Askariserver/issues
