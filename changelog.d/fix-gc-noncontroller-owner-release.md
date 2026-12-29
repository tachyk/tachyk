section: Fixed

- **Garbage collection**: Replica controllers now release only pods they control when labels no longer match their selector, preserving non-controller owner references so shared dependents survive deletion of another owner.
