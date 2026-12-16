# SIEM Basic — Log-parser, detektionsregler og REST API

Et basic SIEM-system i Python, der:
1. Parser web- og systemlogs til et samlet skema (inspireret af ECS) i SQLite.
2. Kører automatiske SQL-detektionsregler og genererer sikkerheds-alerts.
3. Udstiller logs og alerts via et JWT-beskyttet FastAPI-interface.

> **Vigtigt før du starter:**
> - Kør **altid** kommandoer fra rodmappen `siem_basic/` (ikke inde i `api/` eller `parsing/`).
> - Brug altid `python -m ...` (uden `.py`), så imports mellem mapperne virker.
> - **Arbejder du på både Windows og Linux?** Begge maskiner skal bruge den **samme** `.env`-fil, hvis de deler `database/database.db` (ellers kan brugere oprettet på den ene ikke logge ind på den anden). `.env` må aldrig uploades til GitHub.

---

## 1. Opsætning og kørsel på Windows

Åbn en terminal (PowerShell eller Git Bash) i mappen `siem_basic/`:

### Trin 1: Opret virtuelt miljø og installer pakker
```powershell
python -m venv venv
venv\Scripts\activate
python -m pip install -r requirements.txt
```
*(Bruger du Git Bash på Windows, aktiverer du med `source venv/Scripts/activate`.)*

### Trin 2: Opret `.env` og din første API-bruger
```powershell
python -m api.create_env
python -m api.create_user
```
- `create_env` opretter `.env` med tilfældig `PEPPER` og `JWT_SECRET` (køres kun én gang).
- `create_user` spørger interaktivt efter brugernavn, rolle (`viewer` eller `admin`) og password (mindst 12 tegn).

### Trin 3: Parse logfiler til databasen
```powershell
python -m parsing.parser
```
*(Har du en gammel `database/database.db` fra en tidligere version, så slet den først, før du kører parseren.)*

### Trin 4: Start API'et
```powershell
python -m uvicorn api.api:app --host 127.0.0.1 --port 8000
```
API'et kører nu på `http://127.0.0.1:8000` (Swagger UI på `http://127.0.0.1:8000/docs`).

### Trin 5: Start automatisk overvågning på Windows (Terminal 2 — Git Bash)

Da `monitor.sh` er et Bash-script, skal det køres i **Git Bash** (ikke PowerShell/CMD), og `jq` skal installeres og kopieres ind, så Git Bash kan finde det:

   1. Installer `jq` via `winget` (køres én gang):
      ```bash
      winget install jqlang.jq
      ```
   2. Kopiér `jq.exe` ind i Git Bash / MSYS2's `bin`-mappe, så `monitor.sh` kan kalde `jq`:
      ```bash
      cp "$(find "$LOCALAPPDATA/Microsoft/WinGet/Packages" -name "jq*.exe" | head -n 1)" /c/msys64/ucrt64/bin/jq.exe
      ```
      *(Bruger du almindelig Git Bash uden MSYS2, kan stien i stedet være `/usr/bin/jq.exe` eller `/mingw64/bin/jq.exe`.)*
   3. Tjek at både `sqlite3` og `jq` er fundet:
      ```bash
      command -v sqlite3 jq
      ```
   4. Start overvågningsscriptet i en **ny Git Bash-terminal** i `siem_basic/`:
      ```bash
      ./automation/monitor.sh
      ```
      *(Stop med **`Ctrl+C`** når du er færdig.)*

---

## 2. Opsætning og kørsel på Linux

Åbn en terminal i mappen `siem_basic/`:

### Trin 1: Installer systemværktøjer (`sqlite3` og `jq`)
Disse bruges af Bash-scripts i `automation/` og installeres via pakkehåndteringen:
```bash
sudo apt update
sudo apt install sqlite3 jq
```

### Trin 2: Opret virtuelt miljø og installer Python-pakker
```bash
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
```

### Trin 3: Opret `.env` og API-bruger
```bash
python -m api.create_env
python -m api.create_user
```
*(Spring `create_env` over, hvis du allerede har kopieret din `.env` fra Windows.)*

### Trin 4: Parse logfiler og start API'et (Terminal 1)
```bash
python -m parsing.parser
python -m uvicorn api.api:app --host 127.0.0.1 --port 8000
```
Lad denne terminal køre.

### Trin 5: Start automatisk overvågning (Terminal 2)
Åbn en **ny terminal** i `siem_basic/` og start `monitor.sh`:
```bash
chmod +x automation/monitor.sh
./automation/monitor.sh
```
- Scriptet tjekker `logs/` hvert 30. sekund, kører parseren ved ændringer, evaluerer alle `.sql`-regler i `automation/rules/` og gemmer alerts i `alerts.jsonl`.
- **Stop scriptet korrekt:** Tryk **`Ctrl+C`** (trykker du `Ctrl+Z`, pauses det kun i baggrunden — brug i så fald `fg %1` og derefter `Ctrl+C`, eller `jobs` + `kill %1`).

---

## 3. API'et — Endpoints og adgang

Alle endpoints undtagen `/` og `/login` kræver et gyldigt JWT-token (`Authorization: Bearer <token>`), som gælder i **30 minutter**.

| Endpoint | Metode | Adgang | Beskrivelse |
|---|---|---|---|
| `/` | `GET` | Åben | Simpelt sundhedstjek (`{"message": "Log API"}`) |
| `/login` | `POST` | Åben | Validerer brugernavn + password og returnerer et JWT `access_token` |
| `/logs` | `GET` | `viewer`, `admin` | Henter normaliserede logs. Filtre: `username`, `outcome`, `ip`, `limit` (standard `100`) |
| `/alerts` | `GET` | `viewer`, `admin` | Henter sikkerheds-alerts fra `alerts.jsonl`. Filtre: `severity`, `rule`, `ip`, `limit` (standard `100`) |

- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **OpenAPI-specifikation (til Postman import):** `http://127.0.0.1:8000/openapi.json`

---

## 4. Demo-guide: Hvad du kan vise frem

Brug denne rækkefølge til at demonstrere hele flowet fra logfil til API-svar:

1. **Vis sikkerhed ved login (`POST /login`):**
   - Prøv først at kalde `GET /logs` uden token → API'et afviser med `403 Not authenticated`.
   - Prøv et forkert password på `POST /login` → API'et svarer `401 Wrong username or password` (ens fejlbesked uanset om brugernavn eller password er forkert, så brugernavne ikke kan gættes) og logger forsøget i SQLite.
   - Log ind med gyldig bruger og kopiér `access_token`.
2. **Filtrer logs (`GET /logs`):**
   - Alle mislykkede hændelser: `GET /logs?outcome=failure`
   - Alt fra en bestemt IP: `GET /logs?ip=203.0.113.77`
   - Alt for brugeren `root`: `GET /logs?username=root`
   - Kombineret filter (mislykkede logins for `root`): `GET /logs?username=root&outcome=failure`
   - Begræns antal resultater: `GET /logs?outcome=failure&limit=5`
3. **Vis detektionsregler og alerts (`GET /alerts`):**
   - Vis alle alarmer genereret af `monitor.sh`: `GET /alerts`
   - Filtrer efter alvorlighed: `GET /alerts?severity=high`
   - Filtrer efter en bestemt regel: `GET /alerts?rule=web_reconnaissance`
   - Vis brute-force detektion mod selve API'et: Lav 3 forkerte logins på `POST /login`, vent op til 30 sekunder på `monitor.sh`, og kald `GET /alerts?rule=api_failed_logins`.

---

## 5. Test API'et i Swagger (`/docs`)

1. Start API'et og åbn `http://127.0.0.1:8000/docs` i browseren.
2. Åbn **`POST /login`**, tryk **Try it out**, og skriv i **Request body**:
   ```json
   {
     "username": "username",
     "password": "dit password"
   }
   ```
3. Tryk **Execute**. Under **Response body** kopierer du værdien af `access_token` (uden anførselstegn).
4. Tryk på den grønne knap **Authorize** øverst til højre, indsæt tokenet i feltet **Value** (uden ordet `Bearer`), tryk **Authorize** og derefter **Close**.
5. Åbn **`GET /logs`**, tryk **Try it out**, skriv fx `failure` i feltet `outcome`, og tryk **Execute**.
6. Åbn **`GET /alerts`**, tryk **Try it out** og tryk **Execute** for at se dine alerts.

---

## 6. Test API'et i Postman

*(Tip: Du kan importere alle endpoints automatisk i Postman via **Import → Link** → `http://127.0.0.1:8000/openapi.json`.)*

### Log ind og hent token
1. Opret en ny request med metoden **`POST`** til `http://127.0.0.1:8000/login`.
2. Vælg fanen **Body → raw → JSON** og indsæt:
   ```json
   {
     "username": "username",
     "password": "dit password"
   }
   ```
3. Tryk **Send** og kopiér `access_token` fra svaret (uden anførselstegn).

### Kald beskyttede endpoints
1. Opret en ny **`GET`**-request, fx `http://127.0.0.1:8000/logs?outcome=failure`.
2. Gå til fanen **Authorization**, vælg **Bearer Token**, og indsæt dit token i feltet **Token**.
3. Tryk **Send**. *(Tokenet udløber efter 30 minutter — log ind igen for at få et nyt.)*

### Eksempler på URL-filtre i Postman
Filtre tilføjes efter `?` og kombineres med `&`:

| URL | Hvad den viser |
|---|---|
| `http://127.0.0.1:8000/logs` | De 100 nyeste logs |
| `http://127.0.0.1:8000/logs?outcome=failure` | Alle fejlede hændelser (mislykkede logins, HTTP 4xx/5xx m.m.) |
| `http://127.0.0.1:8000/logs?ip=203.0.113.77` | Alle logs fra én bestemt IP-adresse |
| `http://127.0.0.1:8000/logs?username=root` | Alle hændelser for brugeren `root` |
| `http://127.0.0.1:8000/logs?username=root&outcome=failure` | Mislykkede forsøg for `root` |
| `http://127.0.0.1:8000/logs?limit=10` | De 10 nyeste logs |
| `http://127.0.0.1:8000/alerts` | Alle alerts fra `monitor.sh` |
| `http://127.0.0.1:8000/alerts?severity=high` | Kun alerts med alvorlighed `high` (`high`, `medium`, `low`) |
| `http://127.0.0.1:8000/alerts?rule=web_reconnaissance` | Alerts fra én bestemt regel |
| `http://127.0.0.1:8000/alerts?ip=203.0.113.77` | Alle alerts knyttet til én IP |

---

## 7. Sådan virker parseren og detektionsreglerne

### Log-parser (`parsing/parser.py`)
- Tjekker hver linje i `logs/` mod formaterne i `parsing/formats.py`:
  - `common_log_format` (Apache access)
  - `apache_error` (Apache error)
  - `rsyslog_file_format` (syslog)
- **Strict fil-validering:** En fil gemmes kun i SQLite, hvis **alle** linjer matcher det samme kendte format. Ved ukendte eller blandede formater afvises hele filen, og fejllinjerne vises i terminalen.
- Parseren opretter ikke dubletter ved genkørsel (tjekker `line_hash`).
- Enkelt fil kan parses med: `python -m parsing.parser logs/auth.log.txt`

### Detektionsregler (`automation/rules/*.sql`)
Hver alert i `alerts.jsonl` indeholder `rule`, `severity`, `reason`, `action`, `ip`, `count`, `first_seen`, `last_seen`, `log_ids` og `locations`:

| Regel | Hvad den opdager |
|---|---|
| `repeated_failed_logins.sql` | Samme IP med gentagne mislykkede logins i logfilerne |
| `access_denied.sql` | Samme IP med gentagne afviste adgange (`access_denied`, HTTP 401/403) |
| `web_reconnaissance.sql` | Scanning af kendte følsomme stier (fx `/.env`, `/wp-login.php`, `/.git/config`) |
| `same_ip_in_several_logs.sql` | Samme IP observeret på tværs af flere forskellige logkilder |
| `api_failed_logins.sql` | Samme IP med 3 eller flere mislykkede logins mod API'et (`event = 'api_login'`) |

---

## 8. Backup og gendannelse (Linux) - Ikke implementeret endnu

```bash
./automation/backup.sh                 # Opret backup af database.db og alerts.jsonl i backups/
./automation/backup.sh list            # Vis tilgængelige backups
./automation/backup.sh check <navn>    # Verificér integritet med SHA-256 checksum
./automation/backup.sh restore <navn>  # Gendan backup (tjekker checksum først)
```

---

## 9. Projektstruktur

```text
siem_basic/
├── logs/                    Rå logfiler (input)
├── database/database.db     SQLite-database (oprettes automatisk)
├── backups/                 Backups oprettet af backup.sh
├── alerts.jsonl             Genererede alerts fra monitor.sh
├── .env                     Hemmelige nøgler (PEPPER og JWT_SECRET — aldrig på GitHub)
├── requirements.txt
├── README.md
│
├── parsing/                 Parsing og databaselag
│   ├── formats.py           Regex/parsing-regler for hvert logformat
│   ├── log_time.py          Tidszoner og konvertering til UTC
│   ├── schema.py            Fælles 17-felters skema (ECS-inspireret)
│   ├── parser.py            Validerer og indlæser logfiler
│   └── database.py          SQLite-tabeller samt save/get-funktioner
│
├── api/                     REST API og sikkerhed
│   ├── api.py               FastAPI-endpoints (/login, /logs, /alerts)
│   ├── auth.py              JWT-oprettelse, token-verifikation og adgangskontrol
│   ├── passwords.py         Password-hashing med HMAC-SHA256 (PEPPER) + bcrypt (salt)
│   ├── users.py             Oprettelse og opslag af brugere i SQLite
│   ├── create_user.py       Terminal-script til oprettelse af API-brugere
│   ├── config.py            Indlæser PEPPER og JWT_SECRET fra .env
│   └── create_env.py        Genererer .env med kryptografisk tilfældige nøgler
│
└── automation/              Bash-automatisering og SQL-regler
    ├── monitor.sh           Overvåger logs/ og kører detektionsregler hvert 30. sek.
    ├── backup.sh            Backup og gendannelse med SHA-256 kontrol
    └── rules/*.sql          SQL-detektionsregler
```

---

## 10. Vores felter og ECS

Vores skema følger ECS (Elastic Common Schema) og ligger i `parsing/schema.py`:

| Vores felt | ECS |
|---|---|
| `timestamp` | `@timestamp` |
| `timezone` | `event.timezone` |
| `ingest_time` | `event.ingested` |
| `source` | `event.dataset` |
| `log_type` | `event.category` |
| `ip` | `source.ip` |
| `username` | `user.name` |
| `host` | `host.name` |
| `event` | `event.action` |
| `outcome` | `event.outcome` (`success`, `failure`, `unknown`) |
| `severity` | `log.level` |
| `port` | `source.port` |
| `method` | `http.request.method` |
| `path` | `url.path` |
| `protocol` | `http.version` |
| `status` | `http.response.status_code` |
| `referer` | `http.request.referrer` |
| `user_agent` | `user_agent.original` |
| `program` | `process.name` |
| `pid` | `process.pid` |
| `command` | `process.command_line` |
| `message` | `message` |
| `source_file`, `line_number` | `log.file.path`, `log.origin.file.line` |
| `line_hash` | `event.hash` |
| `raw_log` | `event.original` |

---

## 11. Kendte begrænsninger og fremtidigt arbejde

- **Logformater:** Understøtter kun de tre definerede formater; andre logformater afvises.
- **Tidsvindue på API-brute-force:** `api_failed_logins.sql` tæller alle mislykkede API-logins i databasen uden tidsbegrænsning (fx 3 forsøg inden for 5 minutter).
- **Adskilt brugerdatabase:** API-brugere ligger i samme SQLite-fil (`database.db`) som logs; i produktion bør brugerdata adskilles i en separat database.
- **Transportlag og rate limiting:** API'et kører lokalt over HTTP uden TLS/HTTPS og uden rate limiting på `/login`.
- **Roller:** Både `viewer` og `admin` er implementeret i tokens og `auth.py` (`admin_access`), men nuværende endpoints kræver blot gyldigt login (`viewer_access`).
- **Backup:** Mangler at beslutte om vi skal have backup med.