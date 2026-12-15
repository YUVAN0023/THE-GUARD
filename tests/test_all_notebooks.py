"""Static, non-executing checks for the complete THE GUARD Colab pipeline.

These checks run in GitHub Actions without Google Drive, training data or GPU.
They do not assert that model training, Phase 2F or 2G have executed.
"""
import ast
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NOTEBOOKS = [
    "00_THE_GUARD_Setup.ipynb",
    "01_THE_GUARD_EDA.ipynb",
    "02_THE_GUARD_Preprocessing.ipynb",
    "03_THE_GUARD_Dataset_Splitting.ipynb",
    "04_THE_GUARD_Baseline_Models.ipynb",
    "05_THE_GUARD_XGBoost.ipynb",
    "06_THE_GUARD_Isolation_Forest.ipynb",
    "07_THE_GUARD_Autoencoder.ipynb",
    "08_THE_GUARD_Phase_2F_VALIDATION_READY.ipynb",
    "09_THE_GUARD_Independent_Test_PREPARED.ipynb",
    "08_THE_GUARD_Recalibration_v2.ipynb",
    "09_THE_GUARD_Independent_Test_v2.ipynb",
]


def python_from_colab(source: str) -> str:
    """Jupyter shell/magic lines are IPython syntax, not Python syntax."""
    lines = []
    for line in source.splitlines(keepends=True):
        if line.lstrip().startswith(("!", "%")):
            # These are valid in Colab; they need Colab to execute.
            lines.append("\n")
        else:
            lines.append(line)
    return "".join(lines)


@pytest.mark.parametrize("filename", NOTEBOOKS)
def test_notebook_structure_and_code_syntax(filename):
    path = ROOT / "notebooks" / filename
    notebook = json.loads(path.read_text(encoding="utf-8"))
    assert notebook["nbformat"] == 4
    assert notebook["cells"]
    assert notebook.get("metadata") is not None
    code_count = 0
    for index, cell in enumerate(notebook["cells"], start=1):
        assert cell["cell_type"] in ("code", "markdown", "raw")
        assert isinstance(cell["source"], list)
        if cell["cell_type"] == "code":
            code_count += 1
            source = "".join(cell["source"])
            ast.parse(python_from_colab(source), filename=f"{filename}:cell{index}")
            assert cell.get("execution_count") is None, "Commit source only, not execution history"
            assert not cell.get("outputs"), "Notebook outputs must be stripped"
    assert code_count
    payload = path.read_text(encoding="utf-8")
    assert "/content/drive/MyDrive/SENTINEL" not in payload


def test_independent_test_guard_remains_in_place():
    phase2f = json.loads((ROOT / "notebooks" / NOTEBOOKS[8]).read_text(encoding="utf-8"))
    phase2g = json.loads((ROOT / "notebooks" / NOTEBOOKS[9]).read_text(encoding="utf-8"))
    phase2f_code = "\n".join("".join(c["source"]) for c in phase2f["cells"] if c["cell_type"] == "code")
    assert "test.parquet" not in phase2f_code, "Phase 2F must not touch independent test"
    snippets = ["".join(c["source"]) for c in phase2g["cells"] if c["cell_type"] == "code"]
    gate = next(i for i, s in enumerate(snippets) if "ready_for_phase_2g" in s)
    test_read = next(i for i, s in enumerate(snippets) if "pd.read_parquet(test_path" in s)
    assert gate < test_read, "Phase 2G gate must precede independent test reading"
    assert "audit_budget_met" in snippets[gate]
    assert "normalization_reference_sha256" in snippets[gate]
    assert all("test.parquet" not in s for s in snippets[:test_read])


def test_recalibration_v2_preserves_prior_failed_audit_and_no_test_access():
    recal = json.loads((ROOT / "notebooks" / "08_THE_GUARD_Recalibration_v2.ipynb").read_text(encoding="utf-8"))
    code = "\n".join("".join(c["source"]) for c in recal["cells"] if c["cell_type"] == "code")
    assert "original_audit_was_seen" in code
    assert "audit_is_independent_test" in code
    assert "CALIBRATION_FPR=.0008" in code
    assert "TARGET_FPR=.001" in code
    assert "OLD_SCORES" in code and "OLD_REFS" in code
    assert "hybrid_risk_config_v2.json" in code
    assert "test.parquet" not in code
    assert "pd.read_parquet(validation)" in code


def test_independent_v2_gate_uses_versioned_config_before_opening_test():
    tested = json.loads((ROOT / "notebooks" / "09_THE_GUARD_Independent_Test_v2.ipynb").read_text(encoding="utf-8"))
    code = ["".join(c["source"]) for c in tested["cells"] if c["cell_type"] == "code"]
    gate = next(i for i, c in enumerate(code) if "original_audit_was_seen" in c)
    test_read = next(i for i, c in enumerate(code) if "pd.read_parquet(test_path" in c)
    assert gate < test_read
    assert "hybrid_risk_config_v2.json" in code[gate]
    assert "hybrid_v2/normalization_references.npz" in code[gate]
    assert "frozen_after_validation_feedback" in code[gate]
    assert "ready_for_phase_2g" in code[gate]
    assert "normalization_reference_sha256" in code[gate]
    assert all("test.parquet" not in c for c in code[:test_read])


def test_v2_preserves_original_classifier_precision():
    """Early float64 conversion breaks exact saved fusion score agreement."""
    recal = json.loads((ROOT / "notebooks" / "08_THE_GUARD_Recalibration_v2.ipynb").read_text(encoding="utf-8"))
    code = "\n".join("".join(c["source"]) for c in recal["cells"] if c["cell_type"] == "code")
    assert "p=np.asarray(saved['xgb'])" in code
    assert "assert p.dtype==np.float32" in code
    assert "np.array_equal(risk,prior_risk)" in code
    assert "p=np.asarray(saved['xgb'],dtype=np.float64)" not in code

    evaluation = json.loads((ROOT / "notebooks" / "09_THE_GUARD_Independent_Test_v2.ipynb").read_text(encoding="utf-8"))
    evaluate_code = "\n".join("".join(c["source"]) for c in evaluation["cells"] if c["cell_type"] == "code")
    assert "prob=np.asarray(xg.predict_proba(xp))" in evaluate_code
    assert "assert prob.dtype==np.float32" in evaluate_code
    assert "prob=np.asarray(xg.predict_proba(xp),dtype=np.float64)" not in evaluate_code
