# QCI Crypto Inventory 2.4.0

A second corpus, and the second release above 99% precision.

## What changed
Nothing in detection. 2.4.0 is 2.3.6 with a number someone else can reproduce.

## The independent corpus
Twenty files in the benchmark repo, under `independent/`. Fourteen with one cryptographic use. Six with none. Labeled by hand.

QCI 2.4.0: 17 of 17, zero false positives.

## The testbench
2.3.6 scored 83.9% recall and 99.7% precision on Benchmark 2.6.8. This release should match it. If it does, Gate 1 closes: two releases above 99%.
