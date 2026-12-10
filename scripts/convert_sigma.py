"""Validate the Sigma rules and convert them to Splunk SPL and Microsoft Defender XDR KQL.

Usage: python scripts/convert_sigma.py
Requires: pip install pysigma-backend-kusto pysigma-backend-splunk
Output: detections/sigma/converted/{spl,kql}/

Base rules are converted one by one. Correlation rules are loaded together with the base rules
they reference and converted to SPL (the Kusto backend does not support Sigma correlations yet).
"""
import glob
import pathlib
import sys

from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.microsoftxdr import microsoft_xdr_pipeline

OUT = pathlib.Path("detections/sigma/converted")


def check(collection, path) -> bool:
    for rule in collection.rules:
        if rule.errors:
            print(f"{path}: {rule.errors}", file=sys.stderr)
            return False
    return True


def write(name: str, stem: str, queries) -> None:
    target = OUT / name / f"{stem}.{name}"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("\n".join(queries) + "\n", encoding="utf-8")


def main() -> int:
    base = sorted(glob.glob("detections/sigma/*.yml"))
    corr = sorted(glob.glob("detections/sigma/correlations/*.yml"))
    if not base:
        print("No Sigma rules found", file=sys.stderr)
        return 1

    for path in base:
        stem = pathlib.Path(path).stem
        # Fresh copy per backend: pipelines change field names in place.
        c = SigmaCollection.load_ruleset([path])
        if not check(c, path):
            return 1
        # Webserver rules have no Defender XDR table; convert those to SPL only.
        if "webserver" not in pathlib.Path(path).read_text(encoding="utf-8"):
            write("kql", stem, KustoBackend(processing_pipeline=microsoft_xdr_pipeline()).convert(c))
        write("spl", stem, SplunkBackend().convert(SigmaCollection.load_ruleset([path])))
        print(f"OK  {path}")

    for path in corr:
        stem = pathlib.Path(path).stem
        c = SigmaCollection.load_ruleset(base + [path])
        if not check(c, path):
            return 1
        queries = SplunkBackend().convert(c)
        # The collection includes the base rules; keep only the correlation output (last query).
        write("spl", stem, queries[-1:])
        print(f"OK  {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
