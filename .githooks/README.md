# Commit and pull request rules

- No AI signatures in commits, pull requests or comments: no "Generated with ...", no `Co-Authored-By` of an AI tool, no session links.
- The author is the GitHub account that pushes the commit (for example `porczynski` or `visaroy`).

Turn the hook on once in every clone:

```bash
git config core.hooksPath .githooks
```

`commit-msg` then removes the signatures from every message and stops a commit whose author is an AI tool.
The [No AI signatures](../.github/workflows/no-ai-signatures.yml) workflow checks every push, also from clones without the hook, and cleans pull request descriptions and comments.
Tests: `.githooks/test.sh`. The same files are used in all dudenest repositories.
