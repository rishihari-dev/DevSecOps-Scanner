import csv
import json
from pathlib import Path
from datetime import datetime


def parse_file(file_path):

    path = Path(file_path)
    extension = path.suffix.lower() #finds just the extension (ex .csv)

    # Throws error file file does not exist
    if not path.is_file():
        raise FileNotFoundError(f"No file found at {file_path}")
    # CSV specific parser
    elif extension == '.csv':
        with open(path, 'r', encoding='utf-8', newline='') as file:
            reader = csv.DictReader(file)
            return list(reader)  
    # JSON specfic parser
    elif extension == ".json":
        with open(path, "r", encoding="utf-8") as file:
            return json.load(file)  

    lines = {}
    # Generic parser
    with open(path, 'r', encoding='utf-8') as file: #Opens file at path, reads it, python interpets, and names the file "file"
        for lineNum, text in enumerate(file, start = 1):
            lines[lineNum] = text.rstrip("\r\n")
                  #Dictionary key  = Value

    return lines

# This method creates a generalized map for all of the events in records
def generalize_events(records, style):

    if not isinstance(records, list):
        raise ValueError("Events must be in a list!")
    
        # The styles will have the same key, but values depending on how the key is listed in records
        # Records key = dict_map value
    if style == "standard":
        dict_map = {
            "timestamp" : "timestamp",
            "username" : "username",
            "source_ip" : "source_ip",
            "host" : "host",
            "outcome" : "outcome"
        }
    elif style == "alternate":
        dict_map = {
            "timestamp" : "time",
            "username" : "user",
            "source_ip" : "client_ip",
            "host" : "server",
            "outcome" : "result"
        }
    else:
        raise ValueError(f"Unsupported format: {format}")

    generalized_events = []

    for record_num, record in enumerate(records, start=1): #record_num stores the start=1, record is curr of records
        if not isinstance(record, dict):
            raise ValueError(f"Record {record_num}: is not a dictionary")

        generalized_event = {}
        #This method maps each key to value in generalized_event
        for name, source in dict_map.items(): #name is the key, source is the key value
            if source not in record:
                raise ValueError( f"Record {record_num} is missing field {source}")

            value = record[source] #Holds the data assosicated with the record with that value

            if not isinstance(value,str) or not value.strip():
                raise ValueError(
                    f"Record {record_num}'s {source} is blank"
                )

            generalized_event[name] = value.strip() # Create the mapping for each event. (Key --> Record's value)

        outcome = generalized_event["outcome"].lower()

        if outcome in ("failed", "failure"): #Sets the outcome to either failure or success 
            generalized_event["outcome"] = "failure"
        elif outcome == "success":
            generalized_event["outcome"] = "success"
        else:
            raise ValueError(f"{record_num} Outcome {outcome}: is not valid")
        
        generalized_events.append(generalized_event)   

    return generalized_events    



# converts and sorts the events in datetime format form ealiest to latest (all other values kept same)
def prep_events(events):
    for event in events:
        event["timestamp"] = datetime.fromisoformat(event["timestamp"]) #converts current timestamp value into a datetime obj
    events.sort(key = lambda event: event["timestamp"]) #sorts events by keys from ealiests to latest (key = get_timestamp)
    return events 
   
def get_failed_events(events):
    failed_events = []

    for event in events:
        if event["outcome"] == "failure" or event["outcome"] == "failed":
            failed_events.append(event)
    return failed_events

def find_suspicious_activity(events):
    
    events = prep_events(events)
    

    groupings = {} #empty dictionary

    for event in get_failed_events(events):
        key = (event["username"], event["source_ip"], event["host"]) #creates tuple key for id each group (ex.("alice", "192.0.2.10", "research-server"))

        if key not in groupings: #if the key (name, ip, host) is not already part of the grouping, create a new one
            groupings[key] = []

        groupings[key].append(event) #add the event to the existing key

    alerts = [] #empty list of dictionaries
    message = False
    for key, group in groupings.items():
        for i in range (len(group) - 4):
            first_fail = group[i]
            fifth_fail = group[i + 4]

            time_diff = (fifth_fail["timestamp"] - first_fail["timestamp"]) #time between 1st fail and 5th fail

            if time_diff.total_seconds() <= 300: #if the same user fails more than 5 times within 5 mins, throw an alert
                message = True
                alert = {
                    "username": key[0],
                    "source_ip": key[1],
                    "host": key[2],
                    "failure_count": 5,
                    "start": first_fail["timestamp"],
                    "end": fifth_fail["timestamp"]
                }
                alerts.append(alert) #add that alert dictionary to alerts
    if message:
        print("User", alert["username"].upper(), "was flagged for having 5 or more failed logins in 5 minutes")
    return alerts

"""
Main
"""



if __name__ == "__main__": # This ensures it only runs when the file is run directly, not unintentionally 

    csv_records = parse_file("sample2_logins.csv")
    json_records = parse_file("sample_logins.json")

    csv_events = generalize_events(csv_records,"standard")
    json_events = generalize_events(json_records, "alternate")

    print("JSON Event: ")
    print(json_events[0])

    csv_alerts = find_suspicious_activity(csv_events)
    json_alerts = find_suspicious_activity(json_events)

    




""" 
Cheat Sheet

groupings = {} maps each identity tuple to its list of failed events
alert = {...} describes one suspicious finding
alerts = [] holds all those findings

parse_file --> generalize_events --> find_suspicious_activity
"""
    