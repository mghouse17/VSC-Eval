"""Resolve one production-workflow approval with a named operator credential."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from voscus_sdk import VoscusOperatorClient


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("approval_id")
    parser.add_argument("--reject", action="store_true")
    parser.add_argument("--reason", required=True)
    args = parser.parse_args()
    base_url = os.environ["VOSCUS_API_URL"]
    operator_key = Path(os.environ["VOSCUS_OPERATOR_API_KEY_FILE"]).read_text(
        encoding="utf-8"
    ).strip()
    with VoscusOperatorClient(operator_key=operator_key, base_url=base_url) as client:
        if args.reject:
            approval = client.approvals.reject(args.approval_id, reason=args.reason)
        else:
            approval = client.approvals.approve(args.approval_id, reason=args.reason)
    print(f"{approval.approval_id} {approval.status.value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
