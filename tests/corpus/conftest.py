# The corpus is data, never tests: its runner is tests/rules/test_corpus.py.
# Keep pytest from collecting corpus files (test_*.py seeds) when this
# directory is passed on the command line.
collect_ignore_glob = ["*"]
