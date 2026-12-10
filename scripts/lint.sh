#!/usr/bin/env bash
# Static checks that need no cluster and change no file:
#   - bash syntax of every shell script (and ShellCheck, if it is installed);
#   - Python syntax of every Python file;
#   - JSON and YAML files parse (YAML only if PyYAML is installed; the
#     pre-commit hooks check YAML in any case).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
need bash python3
cd "$ROOT"

mapfile -t shell_files < <(find . -name '*.sh' -not -path './.git/*' -not -path './slides/*' | sort)
mapfile -t python_files < <(find . -name '*.py' -not -path './.git/*' -not -path './slides/*' | sort)
mapfile -t yaml_files < <(find . \( -name '*.yaml' -o -name '*.yml' \) -not -path './.git/*' -not -path './slides/*' -not -path './results/*' | sort)
mapfile -t json_files < <(find . -name '*.json' -not -path './.git/*' -not -path './slides/*' -not -path './results/*' | sort)

step "bash -n on ${#shell_files[@]} shell scripts"
for f in "${shell_files[@]}"; do
  bash -n "$f"
done

if command -v shellcheck >/dev/null 2>&1; then
  step "shellcheck (severity: error)"
  shellcheck --severity=error "${shell_files[@]}"
else
  echo "shellcheck is not installed; skipped (the pre-commit hook runs it)"
fi

step "Python syntax of ${#python_files[@]} files"
python3 - "${python_files[@]}" <<'PY'
import ast, sys
for path in sys.argv[1:]:
    with open(path, encoding="utf-8") as f:
        ast.parse(f.read(), path)
PY

step "JSON (${#json_files[@]} files) and YAML (${#yaml_files[@]} files)"
python3 - "${#json_files[@]}" "${json_files[@]}" "${yaml_files[@]}" <<'PY'
import json, sys
count = int(sys.argv[1])
json_files, yaml_files = sys.argv[2:2 + count], sys.argv[2 + count:]
for path in json_files:
    with open(path, encoding="utf-8") as f:
        json.load(f)
try:
    import yaml
except ImportError:
    print("PyYAML is not installed; YAML files were not parsed here")
else:
    for path in yaml_files:
        with open(path, encoding="utf-8") as f:
            list(yaml.safe_load_all(f))
PY

echo "lint passed"
