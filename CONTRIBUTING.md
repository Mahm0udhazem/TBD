# Contributing

Thanks for your interest in TBD. It is licensed under GPL-3.0.

## Ways to help
- Report a bug: open an issue with the OS, Python version, and the steps that
  reproduce it.
- Suggest a feature: open an issue describing the case, not only the mechanism.
- Send code: fork, branch, open a pull request. Small and focused beats large.

## Development setup

```bash
git clone https://github.com/Mahm0udhazem/TBD.git
cd TBD
pip install -r requirements.txt
python TBD.py                 # desktop interface
python TBD.py status          # headless, no Qt needed
```

Run the tests before you open a pull request:

```bash
pip install pytest
python -m pytest tests -q
```

They need no display and no root, and they finish in under a second.

## House rules
- Keep the engines free of interface code. Anything the interface needs goes
  through `ui/app.py`; anything the CLI needs goes in `core/`.
- If a feature cannot work on a platform, say so in the interface and in the
  docs. A rule that silently does nothing is worse than a disabled button.
- Firewall code only touches rules TBD created, and every new backend needs a
  test that asserts the generated command line.
- Be honest about what the heuristics are. Do not describe TBD as an antivirus
  engine, and do not put a claim in the README that the code does not support.
- Both languages must have every key. `tests/test_text_and_guard.py` fails
  otherwise.

## License
By contributing, you agree that your work is licensed under GPL-3.0.
