---
title: Precision and performance
description: How CodeVeto measures false positives and run time. The measured report is not published yet.
section: Background
order: 2
---

## Status

The precision report is being measured. It will run every rule over large bodies of real code (the Python standard library, the website's dependencies and older review code) and record each rule's hit rate. This page will summarize it once it is published; until then it has no numbers.

## What is guaranteed today

- **Error rules stay quiet on clean code.** Every rule runs over CodeVeto's corpus of realistic clean code with every line treated as added, and an `error` rule must report nothing there. The test suite enforces this on every change.
- **Every rule ships examples.** At least two bad examples must produce exactly the expected findings, and at least two good examples must produce none. No good example of any pack may produce an error from any rule.
- **Bounded run time.** Rules use bounded regular expressions on single lines or bounded statements, long lines are scanned in overlapping 4,000-character windows, and each rule and the whole rule run have a time budget. A review that runs over is `incomplete`, never silently clear.
- **Bounded input.** A review reads at most 2,000 files, 1 MiB per file and 32 MiB in total. See [limits](/docs/configuration/#limits).
