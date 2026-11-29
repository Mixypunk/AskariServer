# AskariServer — Guide d'installation TrueNAS SCALE Goldeye

---

## Vue d'ensemble

```
git push  →  GitHub Actions build  →  GHCR image  →  TrueNAS Custom App
```

---

## PARTIE 1 — Préparer GitHub (une seule fois)

### 1.1 Configurer Git et pousser le code

```bash
git config --global user.email "votre@email.com"
git config --global user.name "Mixypunk"
git init
git remote add origin https://github.com/Mixypunk/Askariserver.git
git branch -M main
git add .
git commit -m "initial commit"
git push origin main --force
```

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
      TRUST_PROXY_HEADERS: "true"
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
Accédez à : `http://IP_DU_NAS:7777`

---

## PARTIE 3 — Premier démarrage

### Créer le compte admin (SSH)

```bash
curl -X POST http://localhost:7777/auth/setup \
  -H "Content-Type: application/json" \
  -d '{"username": "admin", "password": "VOTRE_MOT_DE_PASSE"}'
```

### Configurer l'app mobile AskaSound

Dans l'app → Paramètres → URL serveur :
```
http://IP_DU_NAS:7777
```

---

## PARTIE 4 — Mises à jour

```bash
git add .
git commit -m "description du changement"
git push origin main
```

GitHub Actions rebuild automatiquement (~5 min), puis dans TrueNAS :
**Apps** → **askariserver** → **Stop** → **Start**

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

Un admin connecté peut aussi utiliser :

```
POST /auth/admin/reset-password
{"username": "<username ou email>", "new_password": "..."}
```

### Migration de base de données

La fonctionnalité ajoute `users.token_version` et la table
`password_reset_codes`. **Le serveur crée automatiquement ce qui manque au
démarrage**, y compris sur une base existante : un simple redémarrage du
conteneur suffit.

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
| `SECRET_KEY` | — | Clé JWT (obligatoire) |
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
