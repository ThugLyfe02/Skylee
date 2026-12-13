import json
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError
from skylee.sovereign.credentials import Issue, Computation
from skylee.sovereign.discovery import Computation as StudioComputation


def test_credential_schema_matches_frozen_disclosure_boundary():
    root = Path(__file__).resolve().parents[1]
    frozen = next(x for x in json.loads((root/"docs/operation_catalog.json").read_text())
                  if x["operation"]=="credential.issue")
    assert Issue.model_json_schema() == frozen["input_schema"]
    assert StudioComputation(record_id=uuid4(),family="axiom_argus")
    with pytest.raises(ValidationError):
        Computation(record_id=uuid4(),family="axiom_argus")
