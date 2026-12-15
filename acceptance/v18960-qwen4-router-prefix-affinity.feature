# Rendered from the ticket's Acceptance (r73 R2, v18960-668).
# The step definitions are the lane's work: name the tests
# test_scenario_<slug> (the r54 naming contract).
# Run it: python3 tools/acceptance-feature-run.py acceptance/v18960-qwen4-router-prefix-affinity.feature
Feature: v18960-qwen4-router-prefix-affinity — LLM router: keep one session's turns on one Qwen4 card so the llama-server prefix cache hits (to
  Scenario: 1. three healthy Qwen4 nodes behind the alias
    Given three healthy Qwen4 nodes behind the alias
    When the same session sends a second turn that extends the first
    Then both turns reach the same node, and the node's cached prompt tokens for turn two cover the first turn
  Scenario: 2. that node is unhealthy
    Given that node is unhealthy
    When the session sends another turn
    Then the router fails over to another node and the turn succeeds
