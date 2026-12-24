"""Negative controls for the offline UI run. No browser or user files."""
from itertools import product
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import check_ui as ui


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.report = {"suites": [], "errors": []}
        for name, count in ui.MINIMUM.items():
            specs = []
            for index, engine in product(range(count), ui.ENGINES):
                test = dict(projectName=engine, expectedStatus="passed", status="expected",
                            results=[{"status": "passed"}])
                specs.append(dict(title=str(index), line=1, tests=[test]))
            self.report["suites"].append(dict(file=name, specs=[], suites=[dict(specs=specs)]))
        self.cases = self.report["suites"][0]["suites"][0]["specs"]

    def test_split_or_grouped(self):
        split = ui.coverage(self.report)
        self.cases[0]["tests"].extend(self.cases.pop(1)["tests"])
        self.assertEqual(ui.coverage(self.report), split)

    def test_missing_suite(self):
        self.report["suites"].pop()
        with self.assertRaisesRegex(ValueError, "Missing"):
            ui.coverage(self.report)

    def test_duplicate_engine_hides_missing_engine(self):
        self.cases[1]["tests"] = self.cases[0]["tests"]
        with self.assertRaisesRegex(ValueError, "browser coverage"):
            ui.coverage(self.report)

    def test_missing_extra_firefox(self):
        with self.assertRaisesRegex(ValueError, "browser coverage"):
            ui.coverage(self.report, ui.WITH_EXTRA)

    def test_no_skip_retry_or_expected_failure(self):
        test = self.cases[0]["tests"][0]
        for statuses in (["skipped"], ["failed", "passed"], ["failed"]):
            test.update(expectedStatus=statuses[-1], results=[dict(status=s) for s in statuses])
            with self.subTest(statuses=statuses), self.assertRaisesRegex(ValueError, "first-attempt"):
                ui.coverage(self.report)


class TransferTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.source = self.root / "source.html"
        self.source.write_bytes(b"public sample\n")
        self.app = ui.digest(self.source.read_bytes())

    def test_single_copy_and_no_reuse(self):
        path = ui.transfer(self.source, self.root, self.app)
        self.assertEqual(path.read_bytes(), self.source.read_bytes())
        self.assertEqual(list(path.parent.iterdir()), [path])
        with self.assertRaises(FileExistsError):
            ui.transfer(self.source, self.root, self.app)

    def test_changed_source_before_copy(self):
        self.source.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "standalone copy"):
            ui.transfer(self.source, self.root, self.app)

    def test_changed_copy_after_run(self):
        path = ui.transfer(self.source, self.root, self.app)
        path.write_bytes(b"public sample")
        with self.assertRaisesRegex(ValueError, "standalone copy"):
            ui.check_copy(path, self.app)

    def test_unexpected_neighbour(self):
        path = ui.transfer(self.source, self.root, self.app)
        path.with_name("SHA256SUMS").write_text(self.app)
        with self.assertRaisesRegex(ValueError, "standalone copy"):
            ui.check_copy(path, self.app)

    def test_link_to_correct_bytes(self):
        path = ui.transfer(self.source, self.root, self.app)
        path.unlink()
        path.symlink_to(self.source)
        with self.assertRaisesRegex(ValueError, "standalone copy"):
            ui.check_copy(path, self.app)


class RecoveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.backups = [ui.keym2.encrypt(sample, ui.PASSWORD)
                       for _, sample in product(ui.WITH_EXTRA, ui.SAMPLES.values())]

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.add_projects(ui.ENGINES)

    def add_projects(self, projects, offset=0, version="1"):
        for i, (project, method) in enumerate(product(projects, ui.SAMPLES), offset):
            sample = ui.SAMPLES[method]
            folder = self.root / str(i)
            folder.mkdir()
            saved = ui.digest(self.backups[i])
            engine = "firefox" if project == "firefox-extra" else project
            case = dict(engine=engine, project=project, method=method, version=version, offline=True, app="test",
                        standaloneCopy=True,
                        saved=saved, selectedForVerify=saved, selectedForRestore=saved,
                        verifyDownloads=0, bytes=len(sample), original=ui.digest(sample),
                        restored=ui.digest(sample))
            (folder / "recovery.json").write_text(json.dumps(case))
            (folder / "synthetic.keym").write_bytes(self.backups[i])
            (folder / "synthetic.txt").write_bytes(sample)

    def test_all_methods(self):
        self.assertEqual(len(ui.recover(self.root, "test")), 9)

    def test_both_firefox_builds(self):
        self.add_projects(["firefox-extra"], 9, "2")
        self.assertEqual(len(ui.recover(self.root, "test", ui.WITH_EXTRA)), 12)

    def test_duplicate_firefox_version(self):
        self.add_projects(["firefox-extra"], 9)
        with self.assertRaisesRegex(ValueError, "Duplicate Firefox version"):
            ui.recover(self.root, "test", ui.WITH_EXTRA)

    def test_wrong_browser_under_extra_label(self):
        self.add_projects(["firefox-extra"], 9, "2")
        path = self.root / "9/recovery.json"
        path.write_text(json.dumps({**json.loads(path.read_text()), "engine": "webkit"}))
        with self.assertRaisesRegex(ValueError, "Wrong browser"):
            ui.recover(self.root, "test", ui.WITH_EXTRA)

    def test_missing_pair(self):
        (self.root / "5/recovery.json").rename(self.root / "ignored.json")
        with self.assertRaisesRegex(ValueError, "Missing recovery"):
            ui.recover(self.root, "test")

    def test_bad_evidence(self):
        path = self.root / "0/recovery.json"
        case = json.loads(path.read_text())
        for field, value in dict(app="other", offline=False, standaloneCopy=False, method="qr", version="2",
                                 selectedForVerify="wrong", selectedForRestore="wrong",
                                 verifyDownloads=1, restored="wrong").items():
            path.write_text(json.dumps({**case, field: value}))
            with self.subTest(field=field), self.assertRaises(ValueError):
                ui.recover(self.root, "test")

    def test_substituted_download(self):
        (self.root / "0/synthetic.keym").write_bytes(self.backups[1])
        with self.assertRaisesRegex(ValueError, "mismatched backup"):
            ui.recover(self.root, "test")

    def test_wrong_plaintext_with_matching_length(self):
        (self.root / "0/synthetic.txt").write_bytes(b"x" * len(ui.SAMPLE))
        with self.assertRaisesRegex(ValueError, "Plaintext mismatch"):
            ui.recover(self.root, "test")


if __name__ == "__main__":
    unittest.main(verbosity=2)
