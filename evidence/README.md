# Practical Evidence

This directory contains original evidence captured from the Wazuh lab. Evidence is organized by the system activity or exercise it demonstrates.

## Capture standard

A useful terminal capture should retain enough context to identify the command or test input and the resulting output. For decoder testing, preserve the complete relevant Phase 1, Phase 2 and Phase 3 output in the same capture whenever practical.

Use descriptive, stable filenames:

- Environment validation: `environment/wazuh-manager-active.png`
- Exercise 1: `exercise-1/ex1-rule-100201.png`, etc.
- Exercise 2: `exercise-2/ex2-rule-100301.png`, etc.
- Exercise 3: `exercise-3/ex3-rule-100401.png`, etc.

Frequency-based detections should include evidence that shows the sequence and the threshold-triggering event. A screenshot of a single event is not sufficient evidence for a frequency rule.

Only original captures from this lab belong here. Do not substitute peer screenshots, generated mockups or reconstructed terminal output. Avoid capturing passwords, authentication tokens, private keys or unrelated personal information.
