# policies

Developed by: Yasar Mulani

Policy files in the YAML format defined by [ADR-005](../docs/adr/ADR-005-policy-representation.md).

- `example.yaml`: the policy used by `make demo` and the test suite. It matches the simulated world in `src/ars/tools/demo_env.py`.

A policy is validated when it loads. To check a policy file yourself:

```bash
PYTHONPATH=src python3 -c "from ars.policy import load_policy; print(load_policy('policies/example.yaml').revision)"
```
