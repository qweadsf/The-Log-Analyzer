from collections import defaultdict
from datetime import timedelta
from . import parser

def detect(events, config, malformed=0, total=0):
    results = []
    failures = [e for e in events if e.event_type == "authentication" and e.status == "failure"]
    successes = [e for e in events if e.event_type == "authentication" and e.status == "success"]
    groups = defaultdict(list)
    for e in failures: groups[(e.username, e.source_ip)].append(e)
    def add(rule, severity, confidence, summary, event_list, benign, recommendation):
        results.append({"rule_name": rule, "severity": severity, "confidence": confidence, "evidence_summary": summary, "events": event_list, "possible_benign_explanation": benign, "recommended_investigation": recommendation})
    for (user, ip), seq in groups.items():
        seq.sort(key=lambda x: x.timestamp)
        left = 0
        for end, event in enumerate(seq):
            while event.timestamp - seq[left].timestamp > timedelta(minutes=config.failure_window_minutes): left += 1
            window = seq[left:end + 1]
            if len(window) >= config.failed_login_threshold:
                add("Repeated failed logins", "High", "High", f"{len(window)} failed authentications for {user} from {ip} within the configured window.", window, "A user may have mistyped a password or a managed client may be retrying.", "Validate the account owner and source context through approved internal records.")
                break
        for success in successes:
            if success.username == user and success.source_ip == ip:
                prior = [x for x in seq if timedelta(0) <= success.timestamp - x.timestamp <= timedelta(minutes=config.failure_window_minutes)]
                if len(prior) >= config.failed_login_threshold:
                    add("Successful login after failure burst", "High", "Medium", f"A successful authentication followed {len(prior)} failures for {user} from {ip}.", prior + [success], "The user may have corrected a typing error after repeated attempts.", "Confirm the login with the account owner using an established process.")
                    break
    spray = defaultdict(list)
    for e in failures: spray[e.source_ip].append(e)
    for ip, seq in spray.items():
        seq.sort(key=lambda x: x.timestamp)
        left = 0
        for right, event in enumerate(seq):
            while event.timestamp - seq[left].timestamp > timedelta(minutes=config.failure_window_minutes): left += 1
            window = seq[left:right + 1]
            usernames = {x.username for x in window}
            if len(usernames) >= config.spray_username_threshold:
                add("Password-spray-like pattern", "High", "Medium", f"Failures for {len(usernames)} usernames came from {ip} within the configured window.", window, "Shared systems or a test environment can generate failures across accounts.", "Review authorized identity logs and determine whether this source is expected.")
                break
    ordered_failures = sorted(failures, key=lambda x: x.timestamp)
    left = 0
    for end, event in enumerate(ordered_failures):
        while event.timestamp - ordered_failures[left].timestamp > timedelta(minutes=config.failure_window_minutes): left += 1
        window = ordered_failures[left:end + 1]
        if len(window) >= max(10, config.failed_login_threshold * 3):
            add("Elevated authentication failure volume", "Medium", "Medium", f"{len(window)} authentication failures occurred within the configured window.", window, "A planned test or broad misconfiguration can create a temporary increase.", "Compare this count with the expected activity for the reviewed dataset.")
            break
    start, end = config.privileged_start_hour, config.privileged_end_hour
    for e in successes:
        hour = e.timestamp.hour
        inside = start <= hour < end if start < end else hour >= start or hour < end
        if e.privilege_level == "privileged" and not inside:
            add("Privileged login outside baseline hours", "Medium", "Low", f"Privileged authentication for {e.username} occurred outside configured baseline hours.", [e], "On-call work or a timezone mismatch may explain the event.", "Validate the schedule and approved maintenance context.")
    if total and malformed / total > .10:
        add("High malformed-record rate", "Low", "High", f"{malformed} of {total} records were malformed.", [], "Export formatting or an unsupported source schema may explain the issue.", "Check the source export format and correct data quality before relying on results.")
    return results
