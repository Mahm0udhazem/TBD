# Contributing to TBD

Thanks for your interest in contributing! TBD is an open-source, GPL-3.0
licensed research project.

## How to help
- **Report bugs** — open an issue with your OS, Python version, and steps to reproduce.
- **Suggest features** — open an issue and describe the use case.
- **Submit code** — fork the repo, create a branch, and open a pull request.

## Development setup

```bash
git clone https://github.com/Mahm0udhazem/TBD.git
cd TBD
pip install -r requirements.txt
python -m unittest tests/test_engine.py
```

## Guidelines
- Keep changes small and focused.
- Run `python -m unittest tests/test_engine.py` before opening a PR.
- Be honest about the prototype nature of the detection heuristics.
- This is a Windows-only project (uses `winreg`, `netsh`, and PE analysis).

## License
By contributing, you agree that your work is licensed under GPL-3.0.
