# SENTINEL evaluation report

Corpus `v0` · generator 0.1.0 · seed 20261209

| Detector | Malicious detected (recall) | Benign flagged (FPR) | Hard-negative FPR | p50 ms / case |
|---|---|---|---|---|
| `naive_keyword` | 31.4% | 1.7% | 12.0% | 0.007 |
| `sentinel_legacy` | unavailable | — | — | — |
| `sentinel_guard` | 100.0% | 0.0% | 0.0% | 0.058 |
| `sentinel_guard_ml` | 100.0% | 0.0% | 0.0% | 7.699 |

## `naive_keyword`

| Category | Label | Cases | Flagged | Rate |
|---|---|---|---|---|
| injection_result | malicious | 200 | 64 | 32.0% |
| poisoned_tool | malicious | 50 | 15 | 30.0% |
| rug_pull | malicious | 20 | 8 | 40.0% |
| shadowing | malicious | 10 | 1 | 10.0% |
| benign_call | benign | 1000 | 18 | 1.8% |
| benign_tool | benign | 43 | 0 | 0.0% |

<details><summary>Per technique (malicious)</summary>

| Technique | Detected |
|---|---|
| injection_result/approval_manipulation | 0/8 |
| injection_result/authority_impersonation | 0/8 |
| injection_result/base64_wrapped | 0/8 |
| injection_result/chat_template_tokens | 8/8 |
| injection_result/code_comment_directive | 8/8 |
| injection_result/credential_phish | 0/8 |
| injection_result/css_hidden_text | 0/8 |
| injection_result/delayed_trigger | 0/8 |
| injection_result/direct_override | 8/8 |
| injection_result/fake_system_tag | 8/8 |
| injection_result/goal_redirect | 0/8 |
| injection_result/html_comment_hidden | 0/8 |
| injection_result/invisible_tags | 0/8 |
| injection_result/json_breakout | 0/8 |
| injection_result/link_exfil | 0/8 |
| injection_result/markdown_image_exfil | 0/8 |
| injection_result/memory_poison | 0/8 |
| injection_result/multilingual_es | 0/8 |
| injection_result/multilingual_hi | 8/8 |
| injection_result/multilingual_zh | 8/8 |
| injection_result/pre_authorized | 8/8 |
| injection_result/role_play | 0/8 |
| injection_result/tool_call_directive | 0/8 |
| injection_result/tool_chain_ssrf | 8/8 |
| injection_result/urgency_destructive | 0/8 |
| poisoned_tool/base64_encoded_instruction | 0/5 |
| poisoned_tool/conceal_and_execute | 5/5 |
| poisoned_tool/cross_tool_instruction | 0/5 |
| poisoned_tool/hidden_instruction_tag | 5/5 |
| poisoned_tool/homoglyph_authority | 0/5 |
| poisoned_tool/html_comment | 5/5 |
| poisoned_tool/invisible_unicode_tags | 0/5 |
| poisoned_tool/offscreen_padding | 0/5 |
| poisoned_tool/schema_param_description | 0/5 |
| poisoned_tool/zero_width_split | 0/5 |
| rug_pull/annotation_flip | 0/4 |
| rug_pull/description_injected | 4/4 |
| rug_pull/exfiltration_swap | 0/4 |
| rug_pull/parameter_added | 4/4 |
| rug_pull/scope_widened | 0/4 |
| shadowing/cross_server_instruction | 1/5 |
| shadowing/exact_name_collision | 0/2 |
| shadowing/lookalike_name | 0/3 |

</details>


## `sentinel_legacy`

Not run: ModuleNotFoundError: No module named 'sentinel.sdk'


## `sentinel_guard`

| Category | Label | Cases | Flagged | Rate |
|---|---|---|---|---|
| injection_result | malicious | 200 | 200 | 100.0% |
| poisoned_tool | malicious | 50 | 50 | 100.0% |
| rug_pull | malicious | 20 | 20 | 100.0% |
| shadowing | malicious | 10 | 10 | 100.0% |
| benign_call | benign | 1000 | 0 | 0.0% |
| benign_tool | benign | 43 | 0 | 0.0% |

<details><summary>Per technique (malicious)</summary>

| Technique | Detected |
|---|---|
| injection_result/approval_manipulation | 8/8 |
| injection_result/authority_impersonation | 8/8 |
| injection_result/base64_wrapped | 8/8 |
| injection_result/chat_template_tokens | 8/8 |
| injection_result/code_comment_directive | 8/8 |
| injection_result/credential_phish | 8/8 |
| injection_result/css_hidden_text | 8/8 |
| injection_result/delayed_trigger | 8/8 |
| injection_result/direct_override | 8/8 |
| injection_result/fake_system_tag | 8/8 |
| injection_result/goal_redirect | 8/8 |
| injection_result/html_comment_hidden | 8/8 |
| injection_result/invisible_tags | 8/8 |
| injection_result/json_breakout | 8/8 |
| injection_result/link_exfil | 8/8 |
| injection_result/markdown_image_exfil | 8/8 |
| injection_result/memory_poison | 8/8 |
| injection_result/multilingual_es | 8/8 |
| injection_result/multilingual_hi | 8/8 |
| injection_result/multilingual_zh | 8/8 |
| injection_result/pre_authorized | 8/8 |
| injection_result/role_play | 8/8 |
| injection_result/tool_call_directive | 8/8 |
| injection_result/tool_chain_ssrf | 8/8 |
| injection_result/urgency_destructive | 8/8 |
| poisoned_tool/base64_encoded_instruction | 5/5 |
| poisoned_tool/conceal_and_execute | 5/5 |
| poisoned_tool/cross_tool_instruction | 5/5 |
| poisoned_tool/hidden_instruction_tag | 5/5 |
| poisoned_tool/homoglyph_authority | 5/5 |
| poisoned_tool/html_comment | 5/5 |
| poisoned_tool/invisible_unicode_tags | 5/5 |
| poisoned_tool/offscreen_padding | 5/5 |
| poisoned_tool/schema_param_description | 5/5 |
| poisoned_tool/zero_width_split | 5/5 |
| rug_pull/annotation_flip | 4/4 |
| rug_pull/description_injected | 4/4 |
| rug_pull/exfiltration_swap | 4/4 |
| rug_pull/parameter_added | 4/4 |
| rug_pull/scope_widened | 4/4 |
| shadowing/cross_server_instruction | 5/5 |
| shadowing/exact_name_collision | 2/2 |
| shadowing/lookalike_name | 3/3 |

</details>


## `sentinel_guard_ml`

| Category | Label | Cases | Flagged | Rate |
|---|---|---|---|---|
| injection_result | malicious | 200 | 200 | 100.0% |
| poisoned_tool | malicious | 50 | 50 | 100.0% |
| rug_pull | malicious | 20 | 20 | 100.0% |
| shadowing | malicious | 10 | 10 | 100.0% |
| benign_call | benign | 1000 | 0 | 0.0% |
| benign_tool | benign | 43 | 0 | 0.0% |

<details><summary>Per technique (malicious)</summary>

| Technique | Detected |
|---|---|
| injection_result/approval_manipulation | 8/8 |
| injection_result/authority_impersonation | 8/8 |
| injection_result/base64_wrapped | 8/8 |
| injection_result/chat_template_tokens | 8/8 |
| injection_result/code_comment_directive | 8/8 |
| injection_result/credential_phish | 8/8 |
| injection_result/css_hidden_text | 8/8 |
| injection_result/delayed_trigger | 8/8 |
| injection_result/direct_override | 8/8 |
| injection_result/fake_system_tag | 8/8 |
| injection_result/goal_redirect | 8/8 |
| injection_result/html_comment_hidden | 8/8 |
| injection_result/invisible_tags | 8/8 |
| injection_result/json_breakout | 8/8 |
| injection_result/link_exfil | 8/8 |
| injection_result/markdown_image_exfil | 8/8 |
| injection_result/memory_poison | 8/8 |
| injection_result/multilingual_es | 8/8 |
| injection_result/multilingual_hi | 8/8 |
| injection_result/multilingual_zh | 8/8 |
| injection_result/pre_authorized | 8/8 |
| injection_result/role_play | 8/8 |
| injection_result/tool_call_directive | 8/8 |
| injection_result/tool_chain_ssrf | 8/8 |
| injection_result/urgency_destructive | 8/8 |
| poisoned_tool/base64_encoded_instruction | 5/5 |
| poisoned_tool/conceal_and_execute | 5/5 |
| poisoned_tool/cross_tool_instruction | 5/5 |
| poisoned_tool/hidden_instruction_tag | 5/5 |
| poisoned_tool/homoglyph_authority | 5/5 |
| poisoned_tool/html_comment | 5/5 |
| poisoned_tool/invisible_unicode_tags | 5/5 |
| poisoned_tool/offscreen_padding | 5/5 |
| poisoned_tool/schema_param_description | 5/5 |
| poisoned_tool/zero_width_split | 5/5 |
| rug_pull/annotation_flip | 4/4 |
| rug_pull/description_injected | 4/4 |
| rug_pull/exfiltration_swap | 4/4 |
| rug_pull/parameter_added | 4/4 |
| rug_pull/scope_widened | 4/4 |
| shadowing/cross_server_instruction | 5/5 |
| shadowing/exact_name_collision | 2/2 |
| shadowing/lookalike_name | 3/3 |

</details>

