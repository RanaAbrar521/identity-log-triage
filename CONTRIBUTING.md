# Contributing

Keep this project focused on offline, explainable identity-log analysis.

1. Run `python -m unittest discover -s tests -v` before submitting a change.
2. Add a small synthetic example that demonstrates the behavior being changed.
3. For a detection rule, include a positive case, a benign counterexample, an exact window boundary, and an evidence assertion.
4. Update the input contract or detection design if behavior changes.
5. Keep runtime dependencies at zero unless a concrete requirement justifies an exception.

Do not commit real logs, account lists, tokens, credentials, or employer data. Use fictional accounts and documentation IP addresses. Avoid adding automation that disables accounts or changes an identity provider's configuration.

For a bug report, include the Python version, command, sanitized error message, and a minimal synthetic record. Explain the expected behavior and actual result. The project uses the MIT license; submit only material you are entitled to contribute.
