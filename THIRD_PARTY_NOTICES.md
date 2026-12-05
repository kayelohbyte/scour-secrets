# Third-party notices

scour-secrets is licensed under Apache-2.0 (see `LICENSE`). It also ships
material from the projects below under their own licenses.

## gitleaks

- **What:** the default detection ruleset (`config/gitleaks.toml`) and the
  rules' true/false-positive test cases (`cmd/generate/config/rules/*.go`),
  converted by `scripts/import_gitleaks.py` into
  `src/builtin_rules/gitleaks.yaml` and `tests/detection_corpus/gitleaks.yaml`.
  The generated files record the gitleaks commit they came from and list the
  rules that were not imported and the changes made to the rest.
- **Source:** https://github.com/gitleaks/gitleaks
- **License:** MIT

```text
MIT License

Copyright (c) 2019 Zachary Rice

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
