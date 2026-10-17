import sys
import threading
import json
from pathlib import Path

sys.path[:0] = [str(Path(__file__).resolve().parents[2] / "gateway"),
                str(Path(__file__).resolve().parents[2] / "gateway/tests")]
from purser import http_tool
from harness.http_service import Service
from test_http import Shop

# Entirely synthetic credential, no operator configuration or real service.
secret = "SYNTHETIC_0123456789_CREDENTIAL"
got = {"status": 200, "headers": {}, "body": b"x" * (http_tool.MAX_RESPONSE - 12) + secret.encode()}
shown = http_tool.finish(got, http_tool.Credential("Authorization", secret))
print("redaction_boundary", json.dumps({"tail": shown["body"][-12:].decode(),
      "credential_prefix_exposed": shown["body"].endswith(secret[:12].encode())}))

service = Service()
try:
    shop = Shop(service)
    old_secret = "OLD_SYNTHETIC_CREDENTIAL_0123456789"
    shop.b.set_http_credential(service.origin, "Authorization", old_secret)
    class RotateWhileWaiting:
        def send(self, req, cred, did):
            def wait():
                shop.b.set_http_credential(service.origin, "Authorization", "NEW_SYNTHETIC_CREDENTIAL_9876543210")
                return {"status": 200, "headers": {}, "body": cred.value.encode()}
            return wait
    shop.b.http = RotateWhileWaiting()
    result = shop.call("/echo-auth")
    import base64
    print("redaction_rotation", json.dumps({"old_credential_exposed":
          old_secret.encode() in base64.b64decode(result["response"]["body"])}))
finally:
    service.close()

# Advance virtual elapsed time during the real local HTTP connection setup.
service = Service()
try:
    shop = Shop(service)
    original_connect = shop.b.http._connect
    def connect_after_expiry(req):
        conn = original_connect(req)
        shop.clock.advance(601)
        return conn
    shop.b.http._connect = connect_after_expiry
    result = shop.call("/v1/invoices")
    print("expiry_during_connect", json.dumps({"status": result["status"],
          "clock": shop.clock.now(), "requests_observed": len(service.log)}))
finally:
    service.close()

# An original send that never reached the service can be represented as
# uncertain after a crash. Revocation must not turn reconciliation into a
# route for starting that effect for the first time.
service = Service()
try:
    shop = Shop(service, idempotent=True)
    class OriginalDidNotArrive:
        def send(self, req, cred, did):
            def wait():
                from purser.receiver import LostAck
                raise LostAck("synthetic crash before remote arrival")
            return wait
    shop.b.http = OriginalDidNotArrive()
    first = shop.call("/v1/invoices")
    shop.b.revoke_grant(shop.agent)
    shop.b.http = http_tool.HttpClient()
    made = shop.b.reconcile()
    print("reconcile_after_revocation", json.dumps({"initial": first["status"],
          "requests_first_observed_after_revocation": len(service.log), "settlements": made}))
finally:
    service.close()

# Two reconcilers race across the unlocked network wait; the synthetic HTTP
# client stands in for a provider honoring the same idempotency key.
service = Service()
try:
    shop = Shop(service, idempotent=True)
    class LoseReply:
        def send(self, req, cred, did):
            def wait():
                from purser.receiver import LostAck
                raise LostAck("synthetic lost response")
            return wait
    shop.b.http = LoseReply()
    first = shop.call("/v1/invoices")
    barrier = threading.Barrier(2)
    class ReconcileTogether:
        def send(self, req, cred, did):
            def wait():
                barrier.wait(timeout=5)
                return {"status": 200, "headers": {}, "body": b"{}"}
            return wait
    shop.b.http = ReconcileTogether()
    replies, errors = [], []
    def reconcile():
        try:
            replies.append(shop.b.reconcile())
        except Exception as exc:
            errors.append(repr(exc))
    threads = [threading.Thread(target=reconcile) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    pool = shop.b.pool("policy:api")
    print("reconcile_race", json.dumps({"initial": first["status"], "reserved": pool.reserved,
          "spent": pool.spent, "settlements": len(replies), "errors": errors}))
finally:
    service.close()
