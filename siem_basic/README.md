# Start her

Åbn en terminal i mappen `siem_basic`

Lav en venv og installer:

```bash
python -m venv venv
# Windows: venv\Scripts\activate      Linux: source venv/bin/activate
python -m pip install -r requirements.txt
python -m api.make_env
python -m api.create_user alex admin
python -m parsing.parser
python -m uvicorn api.api:app --host 127.0.0.1 --port 8000
```

**Vigtigt:** Kør altid kommandoerne fra mappen `siem_basic` (ikke inde i undermapperne) og brug `python -m ...`
(mappenavn.filnavn uden `.py`). Knappen "Run Python File" i VS Code virker ikke på filerne i `parsing/` og `api/`,
fordi filerne importerer hinanden via mappenavnene.

`api/make_env.py` laver filen `.env` med to hemmelige nøgler (kun første gang). `api/create_user.py` laver en bruger til API'et
og spørger efter et password (mindst 12 tegn). Lav gerne også en `viewer`: `python -m api.create_user anna viewer`.

**Arbejder du på to computere (Windows + VM)?** Så skal begge bruge den SAMME `.env`. Ellers kan en bruger lavet på den ene
ikke logge ind på den anden. `.env` må aldrig på GitHub.

**Har du en gammel `database/database.db`? Slet den først.** Strukturen til logs er ændret. (Tabellen `users` oprettes automatisk.)

Parseren finder selv formatet på hver fil i `logs/`. Linjer der ikke passer, gemmes i tabellen
`rejected_lines`. Kører man `parsing/parser.py` igen, laves der ikke dubletter.

API'et skal fortsat køre i den første terminal. Postman eller Swagger: http://127.0.0.1:8000/docs

**Log ind først.** Alle endpoints undtagen `/` og `/login` kræver et token.
`POST /login` med `{"username": "alex", "password": "..."}` giver et `access_token` (gælder 30 minutter).
I Swagger: tryk **Authorize** og indsæt token. I Postman: Authorization → Bearer Token.

| Endpoint | Adgang | Hvad |
|---|---|---|
| `POST /login` | åben | Brugernavn + password giver et token |
| `GET /logs` | viewer, admin | Logs. Filtre: `source`, `log_type`, `username`, `ip`, `event`, `outcome`, `search`, `since`, `until`, `limit`, `offset` |
| `GET /logs/{id}` | viewer, admin | Én log (alerts peger på disse id'er) |
| `GET /alerts` | viewer, admin | Alerts fra `monitor.sh`. Filtre: `severity`, `rule`, `ip` |
| `GET /rejected` | kun admin | Linjer der ikke passede til formatet |

Postman: Import → Link → `http://127.0.0.1:8000/openapi.json`

## Automatisk overvågning (Linux)

```bash
sudo apt install sqlite3 jq
chmod +x automation/monitor.sh
./automation/monitor.sh
```
Ctrl+Z pauser den kun. Du skal trykke Ctrl+C for at stoppe den i baggrunden. 
Hvis du har trykket Ctrl+Z, så skal du skrive `jobs` i terminalen, og `kill %1` hvor 1 indikerer nummeret på jobbet som du kan se i jobs. 
Du kan også gå tilbage til jobbet med `fg %1` og så trykke Ctrl+C. 

Scriptet tjekker `logs/` hvert 30. sekund. Hvis noget er ændret, kører det parseren og alle regler i `automation/rules/`,
gemmer alerts i `alerts.jsonl` og skriver dem på skærmen. Stop med Ctrl+C (ikke Ctrl+Z).

Hver alert har: `rule`, `severity` (high/medium/low), `reason` (hvorfor den blev flaget), `action` (hvad man bør gøre),
`ip`, `count`, `first_seen`, `last_seen` (UTC), `log_ids` (se dem med `GET /logs/{id}`) og `locations` (fil:linje).

## Backup (Linux)

```bash
./automation/backup.sh                 # lav backup af databasen og alerts.jsonl (i mappen backups/)
./automation/backup.sh list            # vis backups
./automation/backup.sh check <navn>    # tjek at en backup ikke er ændret (SHA-256)
./automation/backup.sh restore <navn>  # gendan (tjekker først)
```

## Mapper og filer

```text
siem_basic/
├── logs/                    dine logfiler (input)
├── database/database.db     laves automatisk (SQLite)
├── backups/                 laves af backup.sh
├── alerts.jsonl             laves af monitor.sh
├── .env                     hemmeligheder (aldrig på GitHub)
├── requirements.txt
├── .gitignore
├── README.md
│
├── parsing/                 fra logfil til database
│   ├── formats.py
│   ├── log_time.py
│   ├── normalized.py
│   ├── parser.py
│   └── database.py
│
├── api/                     API'et og sikkerheden
│   ├── api.py
│   ├── auth.py
│   ├── passwords.py
│   ├── users.py
│   ├── create_user.py
│   ├── config.py
│   └── make_env.py
│
└── automation/              Bash-automatisering og regler
    ├── monitor.sh
    ├── backup.sh
    └── rules/*.sql
```

| Fil | Ansvar |
|---|---|
| `parsing/formats.py` | Kun logformater. Én funktion pr. format, som finder felterne i en linje |
| `parsing/log_time.py` | Alt om tid: år, tidszone, sommer-/vintertid. Gemmer altid UTC |
| `parsing/normalized.py` | Omsætter felterne til vores skema (`outcome`, `log_type` osv.) |
| `parsing/parser.py` | Hovedfilen: finder format, læser linjer, gemmer i databasen |
| `parsing/database.py` | SQLite: gem og hent (bruges også af `api/`) |
| `api/api.py` | Viser logs og alerts. Login og adgangskontrol |
| `api/auth.py` | Login-token (JWT) og roller (viewer / admin) |
| `api/passwords.py` | Hashing af passwords: bcrypt + salt + pepper |
| `api/users.py` | Gemmer og henter API-brugere |
| `api/create_user.py` | Opretter en API-bruger i terminalen |
| `api/config.py` | Læser de hemmelige nøgler (`PEPPER`, `JWT_SECRET`) fra `.env` |
| `api/make_env.py` | Laver `.env` med tilfældige nøgler |
| `automation/backup.sh` | Backup, kontrol og gendannelse |
| `automation/rules/*.sql` | Detektionsregler. Hver regel er ét spørgsmål til databasen |
| `automation/monitor.sh` | Kører parser og regler automatisk og skriver alerts på skærmen (alvorlighed, årsag, fil:linje, handling) |

## Sådan udvider du

- **Nyt logformat:** skriv én funktion i `parsing/formats.py` og sæt den i listen `FORMATS`.
- **Ny regel:** kopier en `.sql`-fil i `automation/rules/` og ret `WHERE` og `HAVING`.
- **Tidszone/år:** øverst i `parsing/log_time.py` (`LOG_ZONE`, `ASSUMED_YEAR`).

## Kendte begrænsninger

- Syslog har hverken år eller tidszone. Vi antager dansk tid og gætter året (`time_source` viser det).
- Parseren læser filerne forfra hver gang (dubletter ignoreres). Ved meget store filer kunne man huske, hvor langt man nåede.
- API'et bruger ikke HTTPS (trafik og tokens sendes i klartekst). I en rigtig bank skal der være TLS.
- Der er ingen begrænsning på antal loginforsøg (rate limiting), så man kan gætte passwords.
- Logfilerne selv er ikke beskyttet mod ændring. Det kræver f.eks. en central logserver eller write-once lagring.
