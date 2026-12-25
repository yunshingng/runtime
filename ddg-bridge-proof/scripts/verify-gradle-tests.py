#!/usr/bin/env python3
"""Require real, non-empty JUnit results for both targeted Android test modules."""

from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

MODULES = {
    "content-scope-scripts-impl": Path(
        "content-scope-scripts/content-scope-scripts-impl/build/test-results/testDebugUnitTest"
    ),
    "subscriptions-impl": Path(
        "subscriptions/subscriptions-impl/build/test-results/testDebugUnitTest"
    ),
}


def collect(module: str, relative_dir: Path, root: Path) -> dict[str, object]:
    result_dir = root / relative_dir
    xml_files = sorted(result_dir.glob("TEST-*.xml"))
    totals = {"tests": 0, "failures": 0, "errors": 0, "skipped": 0}

    for xml_file in xml_files:
        try:
            document = ET.parse(xml_file)
        except (ET.ParseError, OSError) as exc:
            raise RuntimeError(f"Cannot parse JUnit XML {xml_file}: {exc}") from exc

        suites = [
            element
            for element in document.getroot().iter()
            if element.tag.rsplit("}", 1)[-1] == "testsuite"
        ]
        for suite in suites:
            for key in totals:
                try:
                    totals[key] += int(suite.attrib.get(key, "0"))
                except ValueError as exc:
                    raise RuntimeError(
                        f"Invalid {key} count in {xml_file}: {suite.attrib.get(key)!r}"
                    ) from exc

    if not xml_files:
        raise RuntimeError(
            f"{module}: no TEST-*.xml files found in {result_dir}; "
            "the Gradle test task may not have executed."
        )
    if totals["tests"] <= 0:
        raise RuntimeError(
            f"{module}: JUnit reports contain zero tests; refusing to count this as a pass."
        )

    return {
        "module": module,
        "result_directory": str(relative_dir),
        "xml_files": len(xml_files),
        **totals,
        "result": "PASS" if totals["failures"] == 0 and totals["errors"] == 0 else "FAIL",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--root", type=Path, default=Path("."))
    parser.add_argument("--out", type=Path, default=Path("evidence"))
    args = parser.parse_args()

    root = args.root.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)

    results = []
    errors = []
    for module, relative_dir in MODULES.items():
        try:
            results.append(collect(module, relative_dir, root))
        except RuntimeError as exc:
            errors.append(str(exc))

    payload = {
        "predictive_test_selection": "disabled via -Dpts.enabled=false",
        "modules": results,
        "overall": "PASS" if not errors and all(x["result"] == "PASS" for x in results) else "FAIL",
        "errors": errors,
    }
    (out / "unit-test-summary.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )

    lines = [
        "# Android unit-test execution summary",
        "",
        "**Predictive Test Selection:** disabled (pts.enabled=false).",
        "",
        "| Module | Test cases | Failures | Errors | Skipped | XML files | Result |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    for item in results:
        lines.append(
            f"| {item['module']} | {item['tests']} | {item['failures']} | "
            f"{item['errors']} | {item['skipped']} | {item['xml_files']} | {item['result']} |"
        )
    if errors:
        lines.extend(["", "## Validation errors", ""])
        lines.extend(f"- {error}" for error in errors)
    lines.extend(["", f"**Overall:** {payload['overall']}", ""])
    (out / "unit-test-summary.md").write_text("\n".join(lines), encoding="utf-8")

    print("\n".join(lines))
    return 0 if payload["overall"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
