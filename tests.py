from scanner import prep_events, find_suspicious_activity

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

#This tests that everything 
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
        events[i]["username"] = f"user{i}" # Ex. 2nd Alice = user2

    
    alerts = find_suspicious_activity(events)

    assert alerts == [], "Different user shouldn't trigger an alerts"

if __name__ == "__main__":
    test_events1()
    print("Pass: five failures produce the expected alert")

    test_events2()
    print("Pass: different users stay separate")

    print("All tests passed!")