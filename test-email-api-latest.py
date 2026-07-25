from __future__ import annotations

import json
from datetime import datetime, timezone

import http_register_bridge as bridge


def test_payload_parsing() -> None:
    payload = {
        "body": "Enter this temporary verification code to continue:\n\n415286\n\nIf you were not trying to log in to ChatGPT...",
        "from": "noreply@tm1.openai.com",
        "received_at": "2026-05-23T14:28:47Z",
        "status": "success",
        "subject": "Your temporary ChatGPT login code",
    }
    parsed, searchable = bridge.parse_email_api_payload(json.dumps(payload), "")
    assert parsed == payload
    assert "415286" in bridge.extract_six_digit_codes(searchable)
    assert bridge.parse_email_api_received_ts(parsed) == datetime(2026, 5, 23, 14, 28, 47, tzinfo=timezone.utc).timestamp()


def test_latest_old_mail_is_skipped_until_new_mail() -> None:
    old_payload = {
        "body": "Enter this temporary verification code to continue:\n\n111111",
        "received_at": "2026-05-23T14:28:47Z",
        "status": "success",
    }
    new_payload = {
        "body": "Enter this temporary verification code to continue:\n\n415286",
        "received_at": "2026-05-23T14:30:01Z",
        "status": "success",
    }
    responses = [old_payload, new_payload]
    now = [datetime(2026, 5, 23, 14, 29, 0, tzinfo=timezone.utc).timestamp()]

    original_http_get = bridge.http_get
    original_sleep = bridge.time.sleep
    original_time = bridge.time.time
    original_log = bridge.log

    def fake_http_get(url: str, headers=None, timeout: float = 20.0):
        payload = responses.pop(0) if responses else old_payload
        raw = json.dumps(payload)
        return 200, bridge.stringify_json_candidate(payload), raw

    def fake_sleep(seconds: float) -> None:
        now[0] += max(0.1, float(seconds or 0))

    def fake_time() -> float:
        now[0] += 0.1
        return now[0]

    try:
        bridge.http_get = fake_http_get
        bridge.time.sleep = fake_sleep
        bridge.time.time = fake_time
        bridge.log = lambda message: None
        code = bridge.poll_email_api_code(
            "http://ms.outlook007.cc/api/open/email/latest?email=Clotilde.Belfast%40outlook.com",
            blocked_codes=set(),
            timeout_sec=30,
            interval_sec=1,
            not_before_ts=datetime(2026, 5, 23, 14, 29, 0, tzinfo=timezone.utc).timestamp(),
        )
    finally:
        bridge.http_get = original_http_get
        bridge.time.sleep = original_sleep
        bridge.time.time = original_time
        bridge.log = original_log

    assert code == "415286"


if __name__ == "__main__":
    test_payload_parsing()
    test_latest_old_mail_is_skipped_until_new_mail()
    print("[PASS] email API latest received_at filtering")
