"""Notebook syntax and independent-test access ordering checks.

Static tests only: no Drive mounting and no CICIDS data access.
"""
import ast
import json
from pathlib import Path

NOTEBOOK_DIR = Path(__file__).resolve().parents[1] / "notebooks"


def read_notebook(name):
    path = NOTEBOOK_DIR / name
    notebook = json.loads(path.read_text(encoding="utf-8"))
    assert notebook["nbformat"] == 4
    return notebook


def test_phase2f_notebook_compiles_and_never_loads_test():
    notebook = read_notebook("08_THE_GUARD_Phase_2F_VALIDATION_READY.ipynb")
    assert len(notebook["cells"]) == 50
    text = ""
    for cell in notebook["cells"]:
        if cell["cell_type"] == "code":
            code = "".join(cell["source"])
            ast.parse(code)
            text += code
    assert "signed_log1p" in text
    assert "ready_for_phase_2g" in text
    assert "normalization_reference_sha256" in text
    assert "test.parquet" not in text


def test_phase2g_notebook_compiles_and_test_read_occurs_after_gate():
    notebook = read_notebook("09_THE_GUARD_Independent_Test_PREPARED.ipynb")
    code = ["".join(cell["source"]) for cell in notebook["cells"] if cell["cell_type"] == "code"]
    for cell in code:
        ast.parse(cell)
    gate_index = next(i for i, cell in enumerate(code) if "ready_for_phase_2g" in cell)
    test_index = next(i for i, cell in enumerate(code) if "test.parquet" in cell)
    assert gate_index < test_index
    assert "normalization_reference_sha256" in code[gate_index]
    assert all("test.parquet" not in cell for cell in code[:test_index])
    assert "train_test_split" not in "".join(code)
    assert "GridSearchCV" not in "".join(code)
    assert "best_params_" not in "".join(code)
