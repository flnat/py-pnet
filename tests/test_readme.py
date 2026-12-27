import re
from pathlib import Path
from typing import Any

import pytest

README = Path(__file__).parent.parent / "README.md"


def test_readme_examples_run(capsys: pytest.CaptureFixture[str]) -> None:
    examples = re.findall(r"```python\n(.*?)```", README.read_text(), re.DOTALL)
    names: dict[str, Any] = {}
    for example in examples:
        exec(example, names)

    assert len(examples) == 3
    assert capsys.readouterr().out == "192.0.2.1 53 b'hello'\n"
    assert names["closer"].ttl == 1
