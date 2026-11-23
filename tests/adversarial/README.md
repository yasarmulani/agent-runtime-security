# tests/adversarial

Developed by: Yasar Mulani

Attack tests run end to end through the real pipeline. Each test asserts the gateway's decision **and** that the simulated world was not changed.

- `test_phase1_attacks.py`: path traversal, symlink escape, SQL smuggling, confused deputy, disguised destinations, header injection, schema smuggling, audit hygiene, plus the known gap that Phase 2 closes.

Run only these with `make test-adversarial`.
