section: Fixed

- **Workflow linting**: The workflow security lint job sets up Python before running the actionlint wrapper, so it also works on persistent runners without Python on PATH.
