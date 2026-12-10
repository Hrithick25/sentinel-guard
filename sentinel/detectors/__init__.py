"""
SENTINEL detectors for non-LLM domains.

``reference`` holds small, dependency-free implementations used by the self-test and the
test-suite to prove the generic engine end-to-end. The production web / endpoint / network
detectors (phases 3-5) register through the same ``Detector`` interface.
"""
