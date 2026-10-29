from app.services.parser import parse_bytes, ParseFailure
from .conftest import login
from io import BytesIO

HEADER=b"timestamp,event_type,username,source_ip,status,privilege_level\n"

def test_parse_csv_pipe_and_reject_invalid():
    valid=b"2026-01-01T10:00:00Z,authentication,alex,192.0.2.4,success,standard\n"
    rows,warnings,total=parse_bytes(HEADER+valid, ".csv")
    assert len(rows)==1 and rows[0]["raw_line_reference"]==2 and total==1
    rows,_,_=parse_bytes(b"2026-01-01T10:00:00|authentication|alex|192.0.2.4|success|standard\n", ".log")
    assert rows[0]["username"]=="alex"
    for body,code in [(b"\xff", "INVALID_ENCODING"),(HEADER+b"\x00", "NUL_BYTE_REJECTED"),(b"nope\n", "INVALID_CSV_HEADER")]:
        try: parse_bytes(body,".csv")
        except ParseFailure as e: assert e.reason==code
        else: assert False

def test_all_field_validation_codes():
    cases=[(b"bad,authentication,a,192.0.2.1,success,standard", "INVALID_TIMESTAMP"),(b"2026-01-01,authentication,a,not-ip,success,standard", "INVALID_SOURCE_IP"),(b"2026-01-01,authentication,a,192.0.2.1,no,standard", "INVALID_STATUS"),(b"2026-01-01,bad,a,192.0.2.1,success,standard", "INVALID_EVENT_TYPE"),(b"2026-01-01,authentication,a,192.0.2.1,success,bad", "INVALID_PRIVILEGE_LEVEL"),(b"2026-01-01,authentication,,192.0.2.1,success,standard", "EMPTY_USERNAME"),(b"2026-01-01,authentication,"+b"a"*257+b",192.0.2.1,success,standard", "FIELD_TOO_LONG")]
    good=b"2026-01-01,authentication,valid,192.0.2.1,success,standard\n"
    for row,code in cases:
        valid,warnings,total=parse_bytes(HEADER+good*4+row+b"\n", ".csv")
        assert len(valid)==4 and warnings[code]==1 and total==5

def test_malformed_threshold_and_header_extensions():
    good=b"2026-01-01,authentication,valid,192.0.2.1,success,standard\n"
    with_extra=HEADER.rstrip(b"\n")+b",raw_line_reference\n"+good
    assert parse_bytes(with_extra,".csv")[2]==1
    bad=HEADER+b"a,b,c,d,e,f\n"*2
    try: parse_bytes(bad,".csv")
    except ParseFailure as e: assert e.reason=="MALFORMED_LIMIT"
    else: assert False

def test_demo_run_and_reserved_ips(client):
    login(client,"analyst")
    res=client.post("/analysis/demo", follow_redirects=True)
    assert res.status_code==200
    assert b"synthetic data only." in res.data
    assert b"Repeated failed logins" in res.data

def test_authorisation_checkbox_upload_and_raw_input_not_retained(client, app):
    from app.extensions import db
    from app.models import AnalysisRun, ParsedEvent
    login(client,"analyst")
    content=HEADER+b"2026-01-01T10:00:00Z,authentication,privateUser,192.0.2.7,success,standard\n"
    denied=client.post("/analysis/upload",data={"file":(BytesIO(content),"personal-secret.csv")},content_type="multipart/form-data",follow_redirects=True)
    assert b"Confirm that you are authorised" in denied.data
    accepted=client.post("/analysis/upload",data={"authorised":"yes","file":(BytesIO(content),"personal-secret.csv")},content_type="multipart/form-data",follow_redirects=True)
    assert accepted.status_code==200 and b"authorised-local-upload.csv" in accepted.data
    assert b"personal-secret.csv" not in accepted.data
    with app.app_context():
        from app.models import AuditEvent
        run=AnalysisRun.query.filter_by(mode="authorised_local_file").one()
        event=ParsedEvent.query.filter_by(analysis_run_id=run.id).one()
        assert run.source_label=="authorised-local-upload.csv"
        assert event.username=="privateUser" and event.raw_line_reference==2
        audit_text=" ".join(row.safe_metadata for row in AuditEvent.query.all())
        assert "privateUser" not in audit_text and "personal-secret.csv" not in audit_text

def test_upload_extension_and_nul_rejection(client):
    login(client,"analyst")
    denied=client.post("/analysis/upload",data={"authorised":"yes","file":(BytesIO(b"not a document"),"notes.pdf")},content_type="multipart/form-data",follow_redirects=True)
    assert b"selected file is not supported" in denied.data
    nul=client.post("/analysis/upload",data={"authorised":"yes","file":(BytesIO(HEADER+b"\x00"),"events.csv")},content_type="multipart/form-data",follow_redirects=True)
    assert b"could not be analysed" in nul.data

def test_demo_sample_contains_only_reserved_ips():
    import csv, ipaddress
    from pathlib import Path
    reserved=[ipaddress.ip_network("192.0.2.0/24"),ipaddress.ip_network("198.51.100.0/24"),ipaddress.ip_network("203.0.113.0/24")]
    path=Path(__file__).parents[1]/"sample_data"/"synthetic_auth_events.csv"
    with path.open(encoding="utf-8",newline="") as handle:
        for row in csv.DictReader(handle):
            ip=ipaddress.ip_address(row["source_ip"])
            assert any(ip in network for network in reserved)
