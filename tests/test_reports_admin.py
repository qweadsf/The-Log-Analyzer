from .conftest import login

def test_export_permission_and_csv_safety(client, app):
    from datetime import datetime
    from app.extensions import db
    from app.models import Finding, AnalysisRun, User
    with app.app_context():
        user=User.query.filter_by(username="admin").first()
        run=AnalysisRun(initiated_by_user_id=user.id,mode="demo",source_label="synthetic-demo.csv",status="completed")
        db.session.add(run); db.session.flush()
        db.session.add(Finding(analysis_run_id=run.id, rule_name="=formula", severity="Low", confidence="Low", evidence_summary="@value", possible_benign_explanation="x", recommended_investigation="y"))
        db.session.commit()
    login(client,"analyst")
    response=client.get("/reports/export/csv")
    assert response.status_code==200 and b"'=formula" in response.data and b"'@value" in response.data
    assert b"require human analyst validation" in response.data

def test_viewer_cannot_export(client):
    login(client,"viewer")
    assert client.get("/reports/export/csv").status_code==403

def test_admin_settings_validation_and_audit(client, app):
    login(client,"admin")
    good={"failed_login_threshold":"7","failure_window_minutes":"15","spray_username_threshold":"6","privileged_start_hour":"7","privileged_end_hour":"19","max_upload_bytes":"1048576","retention_guidance":"Keep local database only as long as needed."}
    assert client.post("/admin/settings",data=good).status_code==302
    bad={**good,"failed_login_threshold":"0"}
    assert client.post("/admin/settings",data=bad).status_code==400
    assert client.get("/admin/audit").status_code==200

def test_finding_note_status_audit(client, app):
    from app.extensions import db
    from app.models import AnalysisRun, Finding, AnalystNote, AuditEvent, User
    with app.app_context():
        admin=User.query.filter_by(username="admin").first()
        run=AnalysisRun(initiated_by_user_id=admin.id,mode="demo",source_label="synthetic-demo.csv",status="completed")
        db.session.add(run); db.session.flush()
        finding=Finding(analysis_run_id=run.id,rule_name="Repeated failed logins",severity="Medium",confidence="Low",evidence_summary="synthetic evidence",possible_benign_explanation="benign",recommended_investigation="review")
        db.session.add(finding); db.session.commit(); finding_id=finding.id
    login(client,"analyst")
    assert client.post(f"/findings/{finding_id}/update",data={"status":"In Review","note":"Reviewed with synthetic context."}).status_code==302
    with app.app_context():
        assert db.session.get(Finding,finding_id).status=="In Review"
        assert AnalystNote.query.filter_by(finding_id=finding_id).one().note_text=="Reviewed with synthetic context."
        audit=AuditEvent.query.filter_by(action="finding_updated").one()
        assert "Reviewed with synthetic context" not in audit.safe_metadata

def test_safe_404_413_and_500(client, app):
    from io import BytesIO
    def crash(): raise RuntimeError("sensitive internal detail")
    app.config["PROPAGATE_EXCEPTIONS"]=False
    app.add_url_rule("/test-safe-500",view_func=crash)
    login(client,"analyst")
    assert client.get("/missing").status_code==404
    too_big=client.post("/analysis/upload",data={"authorised":"yes","file":(BytesIO(b"x"*(2*1024*1024+1)),"big.csv")},content_type="multipart/form-data")
    assert too_big.status_code==413 and b"exceeds the 2 MB limit" in too_big.data
    failure=client.get("/test-safe-500")
    assert failure.status_code==500 and b"sensitive internal detail" not in failure.data
