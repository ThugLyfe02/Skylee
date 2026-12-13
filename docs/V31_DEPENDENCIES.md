# V3.1 dependency resolution and inventory

`backend/requirements.lock` resolves the declared backend constraints for **CPython 3.12 on Linux x86_64/glibc, using CPU PyTorch**. Every resolved package has an exact version and permitted SHA-256 distribution hashes. The backend Dockerfile installs with `pip --require-hashes`. The ordinary declaration remains `backend/requirements.txt`; do not edit generated pins without regenerating and reviewing the lock.

The default index is PyPI. CPU PyTorch and torchvision distributions come from the official PyTorch CPU index. The extra index is explicit because uv's automatic CPU backend selection is not emitted as a pip index option. All versions and hashes are fixed before installation. GPU serving uses the separate private vLLM image/overlay and requires its own reviewed dependency and image inventory.

## Observed checks

The lock was generated successfully with uv and its CPU resolver. A second `--dry-run --require-hashes` resolution succeeded against the exact lock. This validates dependency resolution and hash-locked admission; it did not install or execute the complete document/model runtime. The test suite used the separate minimal verification environment recorded in `docs/validation/v31/source_checks.json`, whose package versions can differ from the complete runtime lock. Do not interpret test results as a completed Docker build against every locked ML library.

`scripts/dependency_inventory.py` validates exact Python pins, SHA-256 hash formatting/presence, direct requirement membership, CPU torch selection, and the version/integrity fields in the npm v3 lock. It generates `docs/dependency_sbom.cdx.json`, a CycloneDX 1.6 component inventory of **243 resolved Python and JavaScript components**. The generated file also passed validation against the upstream CycloneDX 1.6 JSON Schema; its source URL and schema hash are recorded in `docs/validation/v31/sbom_validation.json`. It records the hashes of the two source locks. It does not infer licenses, invent transitive dependency edges or claim a vulnerability audit.

The inventory includes optional/development npm entries because they exist in the lock. The container base image, operating-system packages, downloaded model weights, confidential-compute firmware, gVisor binary and deployed infrastructure are outside its stated scope. Add their verified identities in the release pipeline. The file is an inventory, not an installed-runtime attestation.

## Regenerate and validate

From the repository root:

```sh
uv pip compile backend/requirements.txt \
  --python-version 3.12 \
  --python-platform x86_64-unknown-linux-gnu \
  --torch-backend cpu --generate-hashes \
  --emit-index-url --emit-index-annotation \
  --default-index https://pypi.org/simple \
  --output-file backend/requirements.lock
python - <<'PY'
from pathlib import Path
path = Path('backend/requirements.lock')
value = path.read_text()
line = '--extra-index-url https://download.pytorch.org/whl/cpu'
if line not in value:
    value = value.replace('--index-url https://pypi.org/simple',
                          '--index-url https://pypi.org/simple\n' + line, 1)
path.write_text(value)
PY
uv pip install --dry-run --require-hashes --index-strategy unsafe-best-match \
  --python .venv/bin/python -r backend/requirements.lock
python scripts/dependency_inventory.py
```

The uv validation flag selects pip-like index merging for two explicitly approved indexes. It does not remove version or hash requirements. Without that flag, uv's default first-index strategy can find an older unrelated package on the CPU index and refuse the exact newer PyPI pin. Actual pip installation uses the exact pins and permitted hashes in the lock.

Use a fresh build environment for the complete Docker build and smoke qualification. A different Python version, architecture or accelerator requires a separately resolved and validated lock; this release does not claim portable ML wheels across all platforms. Base-image digest pinning, OS package snapshots, model revision approval, license review and vulnerability scanning remain independent release inputs.
