# Start her

Åbn en terminal i mappen `siem_basic`

Lav en venv og installer:

```bash
python -m venv venv
# Windows: venv\Scripts\activate or source venv/Scripts/activate      Linux: source venv/bin/activate
python -m pip install -r requirements.txt
python -m api.create_env
python -m api.create_user alex admin
python -m parsing.parser
python -m uvicorn api.api:app --host 127.0.0.1 --port 8000
```

**Vigtigt:** Kør altid kommandoerne fra mappen `siem_basic` (ikke inde i undermapperne) og brug `python -m ...`
(mappenavn.filnavn uden `.py`). Knappen "Run Python File" i VS Code virker ikke på filerne i `parsing/` og `api/`,
fordi filerne importerer hinanden via mappenavnene.

`api/create_env.py` laver filen `.env` med to hemmelige nøgler (kun første gang). `api/create_user.py` laver en bruger til API'et
og spørger efter et password (mindst 12 tegn). Lav gerne også en `viewer`: `python -m api.create_user anna viewer`.

**Arbejder du på to computere?** Så skal begge bruge den SAMME `.env`. Ellers kan en bruger lavet på den ene
ikke logge ind på den anden. `.env` må aldrig på GitHub.

**Har du en gammel `database/database.db`? Slet den først.** Strukturen til logs er ændret (der er kommet nye felter), og tabellen `rejected_lines` findes ikke mere. (Tabellen `users` oprettes automatisk, men du skal lave brugeren igen.)

## Sådan læser parseren logfilerne

Parseren tjekker hver linje i `logs/` mod formaterne i `formats.py`. Den første format-funktion der passer til linjen, bestemmer linjens format.

En fil bliver kun gemt, hvis **alle** linjer har det samme format:

- Passer en linje til intet format, eller er formaterne blandet, afvises hele filen. Der gemmes ingenting fra den.
- De linjer der viser hvorfor, skrives kun på skærmen (højst 20). De gemmes ikke i databasen.
- Passer alle linjer til samme format, gemmes alle linjerne som rækker i tabellen `logs`.

Kører man `parsing/parser.py` igen, laves der ikke dubletter.
Kun én fil: `python -m parsing.parser logs/auth.log.txt`

Formater som parseren kan læse nu: `common_log_format` (Apache access), `apache_error` (Apache error) og `rsyslog_file_format` (syslog, begge rsyslog-tidsformater).

## API'et

API'et skal fortsat køre i den første terminal. 

Postman eller Swagger: http://127.0.0.1:8000/docs

**Log ind først.** Alle endpoints undtagen `/` og `/login` kræver et token.
`POST /login` med `{"username": "alex", "password": "..."}` giver et `access_token` (gælder 30 minutter).
I Swagger: tryk **Authorize** og indsæt token. 
I Postman: Authorization → Bearer Token.

| Endpoint | Adgang | Hvad |
|---|---|---|
| `POST /login` | åben | Brugernavn + password giver et token |
| `GET /logs` | viewer, admin | Logs. Filtre: `source`, `log_type`, `ip`, `username`, `event`, `outcome`, `severity`, `method`, `path`, `status`, `program`, `port`, `pid`, `search`, `since`, `until`, `limit`, `offset` |
| `GET /logs/{id}` | viewer, admin | Én log (alerts peger på disse id'er) |
| `GET /alerts` | viewer, admin | Alerts fra `monitor.sh`. Filtre: `severity`, `rule`, `ip` |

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

sqlite3 og jq er ikke pip pakker og derfor skal de installeres på operativ systemet.

Scriptet tjekker `logs/` hvert 30. sekund. Hvis noget er ændret, kører det parseren. Reglerne i `automation/rules/` kører hver gang (også fordi API'et gemmer login-forsøg direkte i databasen),
gemmer alerts i `alerts.jsonl` og skriver dem på skærmen. Stop med Ctrl+C (ikke Ctrl+Z).

Hver alert har: `rule`, `severity` (high/medium/low), `reason` (hvorfor den blev flaget), `action` (hvad man bør gøre),
`ip`, `count`, `first_seen`, `last_seen` (UTC), `log_ids` (se dem med `GET /logs/{id}`) og `locations` (fil:linje, ikke i `api_failed_logins`, for API-rækker kommer ikke fra en fil).

Reglerne i `automation/rules/`:

| Regel | Hvad den finder |
|---|---|
| `repeated_failed_logins.sql` | Samme IP med flere mislykkede logins i logfilerne |
| `access_denied.sql` | Samme IP med flere afviste adgange (`access_denied`, status 401 eller 403) |
| `web_reconnaissance.sql` | IP'er der prøver kendte følsomme stier (fx `/.env`, `/wp-login.php`, `/.git/config`) |
| `same_ip_in_several_logs.sql` | Samme IP i flere forskellige logfiler |
| `api_failed_logins.sql` | Samme IP med 3 eller flere mislykkede API-logins |


## Test API'et i Swagger (`/docs`)

1. Start API'et og åbn http://127.0.0.1:8000/docs i browseren.
2. Find `POST /login`, tryk **Try it out**, og skriv i feltet **Request body**:
   ```json
   {"username": "alex", "password": "dit password"}
   ```
3. Tryk **Execute**. Under **Response body** står der et `access_token`. Kopiér teksten uden anførselstegn.
4. Tryk **Authorize** (grøn knap øverst til højre), indsæt token i feltet **Value** (uden ordet `Bearer`), tryk **Authorize** og så **Close**.
5. Find `GET /logs`, tryk **Try it out**, skriv fx `404` i feltet `status`, og tryk **Execute**.
   Svaret viser alle logs med statuskode 404.
6. Prøv også `GET /alerts`. Er listen tom, har `monitor.sh` ikke kørt endnu.

Et forkert password giver `401 Wrong username or password`. Uden **Authorize** giver `/logs` og `/alerts` `403 Not authenticated`.

## Test API'et i Postman

1. Lav en ny request. Vælg `POST` og skriv `http://127.0.0.1:8000/login`.
2. Gå til fanen **Body**, vælg **raw**, vælg **JSON** i rullemenuen, og skriv:
   ```json
   {"username": "alex", "password": "dit password"}
   ```
3. Tryk **Send**. Svaret indeholder et `access_token`. Kopiér teksten uden anførselstegn.
4. Lav en ny request. Vælg `GET` og skriv `http://127.0.0.1:8000/logs?status=404`.
5. Gå til fanen **Authorization**, vælg **Bearer Token**, og indsæt token i feltet **Token**.
6. Tryk **Send**. Svaret viser alle logs med statuskode 404.

Tokenet gælder i 30 minutter. Derefter skal du logge ind igen og indsætte et nyt token.


## Flere eksempler i Postman:

Lav en ny request. Vælg `GET`, skriv adressen i tabellen, sæt **Authorization** til **Bearer Token** og tryk **Send**.
Filtre skrives efter `?` og samles med `&`. Et filter der ikke er med, bruges ikke.

### Logs

| Adresse | Hvad den viser |
|---|---|
| `http://127.0.0.1:8000/logs` | De 100 nyeste logs (uden filter) |
| `http://127.0.0.1:8000/logs?status=404` | Web-requests med statuskode 404 |
| `http://127.0.0.1:8000/logs?outcome=failure` | Alt der slog fejl (fx mislykkede logins og 4xx/5xx) |
| `http://127.0.0.1:8000/logs?ip=203.0.113.77` | Alt fra én IP-adresse |
| `http://127.0.0.1:8000/logs?username=root` | Alt om brugeren `root` |
| `http://127.0.0.1:8000/logs?event=login` | Alle logins (SSH) |
| `http://127.0.0.1:8000/logs?event=sudo` | Alle `sudo`-kommandoer |
| `http://127.0.0.1:8000/logs?program=sshd` | Alt der kommer fra programmet `sshd` |
| `http://127.0.0.1:8000/logs?port=40122` | Alt med porten 40122 |
| `http://127.0.0.1:8000/logs?pid=2201` | Alt fra processen med id 2201 |
| `http://127.0.0.1:8000/logs?method=POST` | Web-requests med metoden POST |
| `http://127.0.0.1:8000/logs?path=/.env` | Requests til stien `/.env` |
| `http://127.0.0.1:8000/logs?source=common_log_format` | Kun logs fra Apache access-loggen |
| `http://127.0.0.1:8000/logs?source=rsyslog_file_format` | Kun syslog |
| `http://127.0.0.1:8000/logs?log_type=web_access` | Alle web-logs |
| `http://127.0.0.1:8000/logs?severity=error` | Logs som selv har niveauet `error` |
| `http://127.0.0.1:8000/logs?search=Failed password` | Logs hvor teksten står et sted i den oprindelige linje |

### Flere filtre på én gang

Filtrene samles med `&`, og logs skal passe til dem alle.

| Adresse | Hvad den viser |
|---|---|
| `http://127.0.0.1:8000/logs?ip=198.51.100.44&status=401` | Mislykkede web-logins fra én IP |
| `http://127.0.0.1:8000/logs?event=login&outcome=failure` | Mislykkede SSH-logins |
| `http://127.0.0.1:8000/logs?program=sshd&username=root&outcome=failure` | Mislykkede SSH-logins for `root` |

### Tid og sider

| Adresse | Hvad den viser |
|---|---|
| `http://127.0.0.1:8000/logs?since=2026-01-15&until=2026-01-16` | Logs fra den 15. januar 2026 (tiderne i databasen er UTC) |
| `http://127.0.0.1:8000/logs?limit=5` | Kun de 5 nyeste logs |
| `http://127.0.0.1:8000/logs?limit=5&offset=5` | De næste 5 (side 2). `limit` kan være fra 1 til 1000 |

Svaret har altid `total` (hvor mange logs der passer), `limit`, `offset` og listen `logs`.

### Én log

| Adresse | Hvad den viser |
|---|---|
| `http://127.0.0.1:8000/logs/1` | Log nummer 1. Alerts peger på id'er (`log_ids`), som kan slås op her |

### Alerts - Husk at kør monitor.sh først

| Adresse | Hvad den viser |
|---|---|
| `http://127.0.0.1:8000/alerts` | Alle alerts fra `monitor.sh` |
| `http://127.0.0.1:8000/alerts?severity=high` | Kun alerts med alvorlighed `high` (også `medium` og `low`) |
| `http://127.0.0.1:8000/alerts?rule=web_reconnaissance` | Kun én regel. De andre regler er `access_denied`, `repeated_failed_logins`, `same_ip_in_several_logs` og `api_failed_logins` |
| `http://127.0.0.1:8000/alerts?ip=203.0.113.77` | Alle alerts for én IP |

En tom liste (`"total": 0`) i `/alerts` betyder, at `monitor.sh` ikke har kørt (den er til Linux), eller at ingen regel har fundet noget.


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
│   ├── schema.py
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
│   └── create_env.py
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
| `parsing/schema.py` | Vores skema (følger ECS) skrevet ét sted, og omsætningen fra et formats felter til skemaet (`outcome`, `log_type` osv.) |
| `parsing/parser.py` | Hovedfilen: tjekker hver linje mod formaterne, afviser filer med blandede formater, gemmer rækkerne i databasen |
| `parsing/database.py` | SQLite: laver tabellerne (felterne kommer fra `schema.py`), gem og hent (bruges også af `api/`) |
| `api/api.py` | Viser logs og alerts. Login og adgangskontrol |
| `api/auth.py` | Login-token (JWT) og roller (viewer / admin) |
| `api/passwords.py` | Hashing af passwords: bcrypt + salt + pepper |
| `api/users.py` | Gemmer og henter API-brugere |
| `api/create_user.py` | Opretter en API-bruger i terminalen |
| `api/config.py` | Læser de hemmelige nøgler (`PEPPER`, `JWT_SECRET`) fra `.env` |
| `api/create_env.py` | Laver `.env` med tilfældige nøgler |
| `automation/backup.sh` | Backup, kontrol og gendannelse |
| `automation/rules/*.sql` | Detektionsregler. Hver regel er ét spørgsmål til databasen |
| `automation/monitor.sh` | Kører parser (når logs er ændret) og regler automatisk og skriver alerts på skærmen (alvorlighed, årsag, fil:linje, handling) |

## Overvågning af API-login

API'et gemmer hvert loginforsøg (lykkedes / mislykkedes, IP og brugernavn) som en række i databasen (`event` = `api_login`),
og reglen `automation/rules/api_failed_logins.sql` giver en alert når samme IP har 3 eller flere mislykkede API-logins.
`monitor.sh` kører reglerne hver gang, så du behøver ikke gøre andet.

Test: lav 3 forkerte logins på `POST /login` (fx i Swagger), vent op til 30 sekunder (eller kør `./automation/monitor.sh --once`),
og se alerten med `GET /alerts?rule=api_failed_logins`. Lokalt er IP'en altid `127.0.0.1`.

## Vores felter og ECS

Vores skema følger ECS (Elastic Common Schema). Skemaet står i `parsing/schema.py`.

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

`time_source`, `extra` og `schema_version` er vores egne felter. Et felt der ikke har en værdi i en linje, er tomt (`""`) eller `0` for tal.

`outcome` følger statuskoderne: 2xx er `success`, 4xx og 5xx er `failure`, og 1xx og 3xx er `unknown` (ECS har kun `success`, `failure` og `unknown`).

## Sådan udvider du

- **Nyt logformat:** skriv én funktion i `parsing/formats.py` og sæt den i listen `FORMATS`.
- **Ny regel:** kopier en `.sql`-fil i `automation/rules/` og ret `WHERE` og `HAVING`.
- **Tidszone/år:** øverst i `parsing/log_time.py` (`LOG_ZONE`, `ASSUMED_YEAR`).

## Kendte begrænsninger

- Parseren kan kun læse de tre formater ovenfor. Andre formater (fx Apache 2.2 fejllinjer, Apache med eget `LogFormat` og andre syslog-opsætninger) afvises, og hele filen afvises, hvis den indeholder en linje i et format parseren ikke kender.
- Reglen `api_failed_logins` tæller alle mislykkede API-logins i databasen og bruger ikke et tidsvindue (fx 3 på 5 minutter). API-logins ligger i samme database som logs og brugere, så en angriber med adgang til `database.db` kan rette i dem (en egen `users.db` er fremtidigt arbejde).
- Syslog har hverken år eller tidszone. Vi antager dansk tid og gætter året (`time_source` viser det).
- Parseren læser filerne forfra hver gang (dubletter ignoreres). Ved meget store filer kunne man huske, hvor langt man nåede. Filen læses også helt ind i hukommelsen, før den gemmes.
- API'et bruger ikke HTTPS (trafik og tokens sendes i klartekst). I en rigtig bank skal der være TLS.
- Der er ingen begrænsning på antal loginforsøg (rate limiting), så man kan gætte passwords.
- Logfilerne selv er ikke beskyttet mod ændring. Det kræver f.eks. en central logserver eller write-once lagring.
- API'et har to roller, viewer og admin, men i den nuværende version har de samme adgang: alle endpoints kræver et gyldigt token, men ingen endpoints er kun for admin. Rollen admin er forberedt i auth.py (admin_access), så et endpoint senere kan begrænses til administratorer.