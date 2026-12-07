"""Send a prompt through PromptShield and save the signed execution receipt."""
import argparse
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prompt")
    parser.add_argument("--base-url", default="http://127.0.0.1:3000")
    parser.add_argument("--policy", choices=("balanced", "strict", "privacy-first"), default="balanced")
    parser.add_argument("--receipt", type=Path, required=True)
    args = parser.parse_args()

    request = Request(
        args.base_url.rstrip("/") + "/api/v1/firewall",
        data=json.dumps({"prompt": args.prompt, "policy": args.policy}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        try:
            result = urlopen(request, timeout=10)
        except HTTPError as error:
            # Execution failures can still return a signed receipt.
            result = error
        with result:
            status = result.status
            body = json.load(result)
    except (URLError, TimeoutError, ValueError, OSError):
        parser.exit(1, "Could not read a PromptShield response.\n")

    if not isinstance(body, dict) or "trace" not in body or "receipt" not in body:
        parser.exit(1, f"PromptShield returned HTTP {status} without a signed execution receipt.\n")
    trace = body["trace"]
    print(f"{trace['final_decision']} · policy {trace['policy_id']} · adapter calls {trace['upstream_invocations']}")
    if body.get("response") is not None:
        print(body["response"])
    if trace["error"]:
        print(trace["error"]["message"])
    try:
        with args.receipt.open("x", encoding="utf-8") as output:
            json.dump(body["receipt"], output, indent=2)
            output.write("\n")
    except OSError:
        parser.exit(1, "Could not create the receipt file. Choose a new writable path.\n")
    print(f"Receipt saved to {args.receipt}")
    return int(status >= 400)


if __name__ == "__main__":
    raise SystemExit(main())
