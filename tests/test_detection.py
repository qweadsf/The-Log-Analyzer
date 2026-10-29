from datetime import datetime, timedelta
from types import SimpleNamespace
from app.services.detection import detect

def event(minute, username="user", ip="192.0.2.1", status="failure", privilege="standard"):
    return SimpleNamespace(timestamp=datetime(2026,1,1,10,0)+timedelta(minutes=minute),event_type="authentication",username=username,source_ip=ip,status=status,privilege_level=privilege)

def config():
    return SimpleNamespace(failed_login_threshold=5,failure_window_minutes=10,spray_username_threshold=5,privileged_start_hour=8,privileged_end_hour=18)

def names(rows, malformed=0,total=0):
    return {x["rule_name"] for x in detect(rows,config(),malformed,total)}

def test_each_defensive_detection_rule():
    burst=[event(i) for i in range(5)]
    assert "Repeated failed logins" in names(burst)
    assert "Successful login after failure burst" in names(burst+[event(5,status="success")])
    spray=[event(i,username=f"u{i}",ip="198.51.100.2") for i in range(5)]
    assert "Password-spray-like pattern" in names(spray)
    high_volume=[event(i//2,username=f"v{i}",ip="203.0.113.2") for i in range(16)]
    assert "Elevated authentication failure volume" in names(high_volume)
    privileged=event(0,status="success",privilege="privileged")
    privileged.timestamp=privileged.timestamp.replace(hour=2)
    assert "Privileged login outside baseline hours" in names([privileged])
    assert "High malformed-record rate" in names([],malformed=3,total=10)

def test_normal_events_do_not_trigger_rules():
    rows=[event(0,"a",status="success"),event(60,"b",ip="192.0.2.2",status="success"),event(120,"c",ip="192.0.2.3",status="failure")]
    assert names(rows)==set()
