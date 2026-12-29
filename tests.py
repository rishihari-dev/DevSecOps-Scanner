import csv
import json
import tempfile
import unittest

from pathlib import Path



from scanner import prep_events, find_suspicious_activity, get_failed_events

def ex_events():
    events = []

    for min in range(5) :
        event = {
            "timestamp": f"2026-11-20T12:0{min}:00+00:00",
            "username": "alice",
            "source_ip": "192.0.2.10",
            "host": "research-server",
            "outcome": "failure"
        }

        events.append(event)

    return events

#This tests that everything is working as expecred with the ex_events
def test_events1():
    events = ex_events()
   
    alerts = find_suspicious_activity(events)

    assert len(alerts) == 1, "alerts should have one event"

    alert = alerts[0]

    assert alert["username"] == "alice", "Wrong username"
    assert alert["source_ip"] == "192.0.2.10", "Wrong source IP"
    assert alert["host"] == "research-server", "Wrong host"
    assert alert["failure_count"] == 5, "Wrong failure count"

    assert alert["start"].isoformat() == "2026-11-20T12:00:00+00:00"
    assert alert["end"].isoformat() == "2026-11-20T12:04:00+00:00"

# This is to make sure different users don't trigger an alert when 
# failing logins close together
def test_events2():
    events = ex_events()

    for i in range(len(events)):
        events[i]["username"] = f"user{i}" # Ex. 2 Alice = user2

    
    alerts = find_suspicious_activity(events)

    assert alerts == [], "Different user shouldn't trigger an alerts"
def test_events3():
    ALPHA = failures("adam", "case-1", "192.0.2.10", 
                 ["09:00:00", "09:00:58", "09:02:02", "09:02:55", "09:04:00"]) 
    ALPHA.append(dict(ALPHA[-1], timestamp="2026-12-21T09:04:30+00:00", outcome="success")) # Add a successful login

    alerts = find_suspicious_activity(ALPHA)
    
    assert len (alerts) == 1, "3 failed"

def test_events4():
    BETA = failures("bob", "case-02", "192.0.2.11",
                ["10:00:00", "10:00:45", "10:01:20", "10:02:00", "10:03:00"])
    BETA[1]["source_ip"] = "192.0.2.12"
    BETA[3]["source_ip"] = "192.0.2.12"

    alerts = find_suspicious_activity(BETA)
    assert len (alerts) == 0, "4 failed"

def test_events5():
    CEDAR = failures("cedric", "case-03", "192.0.2.22",
            ["11:00:00", "11:01:00", "11:02:00", "11:03:00", "11:05:01"]) # Not within 5 secs
    alerts = find_suspicious_activity(CEDAR)
    assert len (alerts) == 0, "5 failed"

def test_events6():
    DELTA = failures("daniel", "case-04", "192.0.2.33",
                ["12:00:00", "12:02:00", "12:03:00", "12:03:00", "12:05:00"])
    alerts = find_suspicious_activity(DELTA)
    assert len (alerts) == 1, "6 failed"

def test_events7():
    times = ["11:00:00","11:01:00","11:02:00","11:03:00","11:04:00","11:05:01", "11:06:00"] # Only 2-6 fit 5 min 
    ELPH = failures("elle", "case-05", "192.0.2.44", times)
    alerts = find_suspicious_activity(ELPH)
    assert len (alerts) == 1, "7 Failed"

def failures(username, host, address, times):
    events = []

    for time in times:
        event = {
            "timestamp" : f"2026-12-21T{time}+00:00",
            "username" : username,
            "source_ip" :address,
            "host": host,
            "outcome": "failed"
        }
        events.append(event)
    return events

 
if __name__ == "__main__":
    test_events1()
    print("Pass: five failures produce the expected alert")

    test_events2()
    print("Pass: different users stay separate")

    test_events3()
    print("Pass: success after 5 failed still raises an alert")

    test_events4()
    print("Pass: different IPs stay separate")

    test_events5()
    print("Pass: a login outside of 5 min is not counted")

    test_events6()
    print("Pass: logins at the same time still count as 2 seperate logins")

    print("All tests passed!")