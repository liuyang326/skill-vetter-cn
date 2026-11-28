#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""skill-vetter-cn 自动化测试（Python 标准库 unittest，无第三方依赖）。"""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "scan_skill.py"
FIXTURES = ROOT / "tests" / "fixtures"
GOOD = FIXTURES / "good-skill"
EVIL = FIXTURES / "evil-skill"


def run(*args):
    return subprocess.run(
        [sys.executable, str(SCRIPT)] + list(args),
        capture_output=True, text=True, encoding="utf-8",
    )


def load_findings(args):
    result = run(*(list(args) + ["--json"]))
    return json.loads(result.stdout)


class TestScanSkill(unittest.TestCase):

    def test_good_skill_is_safe(self):
        data = load_findings([str(GOOD)])
        self.assertEqual(data["summary"]["score"], 0)
        self.assertEqual(data["summary"]["risk_level"], "SAFE")
        self.assertEqual(data["summary"]["counts"]["CRITICAL"], 0)
        self.assertEqual(data["summary"]["counts"]["HIGH"], 0)

    def test_evil_skill_is_critical(self):
        data = load_findings([str(EVIL)])
        self.assertEqual(data["summary"]["risk_level"], "CRITICAL")
        self.assertGreaterEqual(data["summary"]["counts"]["CRITICAL"], 3)
        rules = {f["rule"] for f in data["findings"]}
        self.assertIn("RCE-001", rules)
        self.assertIn("INJECT-001", rules)
        self.assertIn("SECRET-002", rules)
        self.assertIn("DESTRUCT-001", rules)

    def test_json_format(self):
        result = run(str(EVIL), "--json")
        data = json.loads(result.stdout)
        self.assertIn("summary", data)
        self.assertIn("findings", data)
        self.assertEqual(data["summary"]["tool_version"], "1.0.0")

    def test_markdown_format(self):
        result = run(str(EVIL), "--format", "md")
        self.assertIn("# Skill 安全审查报告", result.stdout)
        self.assertIn("风险评分", result.stdout)
        self.assertIn("发现详情", result.stdout)

    def test_text_format_default(self):
        result = run(str(EVIL))
        self.assertIn("Skill 安全审查报告", result.stdout)
        self.assertIn("CRITICAL", result.stdout)

    def test_strict_exit_code(self):
        self.assertEqual(run(str(EVIL), "--strict").returncode, 1)
        self.assertEqual(run(str(GOOD), "--strict").returncode, 0)

    def test_output_to_file(self):
        out = FIXTURES / "_tmp_report.md"
        try:
            result = run(str(EVIL), "--format", "md", "--output", str(out))
            self.assertEqual(result.returncode, 0)
            self.assertTrue(out.is_file())
            self.assertIn("Skill 安全审查报告", out.read_text(encoding="utf-8"))
        finally:
            if out.exists():
                out.unlink()

    def test_fold_prevents_score_inflation(self):
        """NET-001 是 INFO 且同类命中折叠，正常 skill 不应被外部 URL 刷分。"""
        data = load_findings([str(GOOD)])
        self.assertEqual(data["summary"]["counts"]["INFO"], 0)
        self.assertEqual(data["summary"]["score"], 0)

    def test_missing_directory(self):
        result = run(str(FIXTURES / "not-exist"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("错误", result.stderr)


if __name__ == "__main__":
    unittest.main()
