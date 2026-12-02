import sqlite3
from fastapi import FastAPI, HTTPException
from database import get_logs

"""
This file makes the logdata available through FastAPI-API

"""

#An instance of the FastAPI class. 
#The variable app references our API application.
#It also create these routes: /docs - Swagger UI, /redoc - Alternativ API-documentation, /openapi.json - API specification in JSON
app = FastAPI(title="Log API")

#This function receives our logs and five optional filters
def filter_logs(logs, source="", username="", ip="", result="", search=""):
    filtered = []
    for log in logs:

        #If statements to check if the source and the source provided from the logs are the same
        #If they are the same, continue - skip this iteration and go to the next iteration
        if source and log["source"].lower() != source.lower():
            continue
        if username and log["username"].lower() != username.lower():
            continue
        if ip and log["ip"] != ip:
            continue
        if result and log["result"].lower() != result.lower():
            continue
        if search and search.lower() not in log["raw_log"].lower():
            continue
        filtered.append(log)
    return filtered


# API ENDPOINTS

#This is a decorator which means: It registers the home() function as the function responsible for handling HTTP GET requests to the root path /.
#When a client sends a GET request to: http://127.0.0.1:8000/ FastAPI executes the home() function.
#FastAPI automatically converts our Python dictionary into JSON before returning the HTTP response to the client.
#This process is called JSON serialization.

#/TODO: We could implement database-level filtering using SQL: This would allow SQLite to perform the filtering before returning the records to Python, reducing memory consumption and improving scalability.

@app.get("/")
def home():
    return {"message": "Log API"}


#Its responsibility is to retrieve log records from the database, apply the requested filters and return the results to the client.
@app.get("/logs")             # Registers the function as the handler for HTTP GET requests to /logs.
def logs(source: str = "", username: str = "", ip: str = "",
         result: str = "", search: str = ""):
    try:
        all_logs = get_logs() # Retrives data from the database
    except sqlite3.Error:
        #HTTPException - FastAPI's HTTP exception class
        #503 - 	Service Unavailable
        raise HTTPException(status_code=503, detail="Database unavailable. Run parser.py first.")
    return filter_logs(all_logs, source.strip(), username.strip(),
                       ip.strip(), result.strip(), search.strip())
