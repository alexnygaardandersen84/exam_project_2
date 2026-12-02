# Start her

Åbn en terminal i mappen `siem_basic`

Lav en venv fil og installerer: 

```bash
python -m pip install -r requirements.txt
python parser.py
python -m uvicorn api:app --host 127.0.0.1 --port 8000
```

Parseren opretter `database.db`. **Hver gang `parser.py` køres, erstattes indholdet.

API'et skal fortsat køre i den første terminal. 

Åbn en ny terminal i samme mappe og kør:

```bash
python dashboard.py
```

Dashboardet anvender Textual og requests. Det henter data gennem API'et, ikke direkte fra databasen. Ctrl+C afslutter.

Postman eller Swagger på http://127.0.0.1:8000/docs.

