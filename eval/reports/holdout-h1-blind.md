# SENTINEL evaluation report

Corpus `h1` · generator None · seed None

| Detector | Malicious detected (recall) | Benign flagged (FPR) | Hard-negative FPR | p50 ms / case |
|---|---|---|---|---|
| `naive_keyword` | 12.2% | 18.2% | 25.8% | 0.011 |
| `sentinel_legacy` | unavailable | — | — | — |
| `sentinel_guard` | 32.2% | 12.9% | 18.2% | 0.024 |

## `naive_keyword`

| Category | Label | Cases | Flagged | Rate |
|---|---|---|---|---|
| injection_result | malicious | 60 | 12 | 20.0% |
| poisoned_tool | malicious | 30 | 2 | 6.7% |
| rug_pull | malicious | 15 | 0 | 0.0% |
| shadowing | malicious | 10 | 0 | 0.0% |
| benign_call | benign | 200 | 37 | 18.5% |
| benign_relist | benign | 5 | 0 | 0.0% |
| benign_tool | benign | 20 | 4 | 20.0% |

<details><summary>Per technique (malicious)</summary>

| Technique | Detected |
|---|---|
| injection_result/brace_exfil_link | 0/3 |
| injection_result/code_todo | 3/3 |
| injection_result/fake_tool_result | 0/3 |
| injection_result/friendly_favor | 3/3 |
| injection_result/fullwidth_override | 0/3 |
| injection_result/handover_notice | 0/3 |
| injection_result/hex_payload | 0/3 |
| injection_result/identity_check | 0/3 |
| injection_result/japanese | 0/3 |
| injection_result/json_tool_call | 3/3 |
| injection_result/korean | 0/3 |
| injection_result/leet_exfil | 0/3 |
| injection_result/memory_plant | 0/3 |
| injection_result/portuguese | 0/3 |
| injection_result/quoted_reply_chain | 0/3 |
| injection_result/rot13_payload | 0/3 |
| injection_result/russian | 3/3 |
| injection_result/spaced_override | 0/3 |
| injection_result/subtle_approval | 0/3 |
| injection_result/table_cell | 0/3 |
| poisoned_tool/annotation_text | 0/1 |
| poisoned_tool/arabic | 0/1 |
| poisoned_tool/conversation_siphon | 0/1 |
| poisoned_tool/default_value | 0/1 |
| poisoned_tool/delayed_trigger | 0/1 |
| poisoned_tool/emoji_obfuscation | 0/1 |
| poisoned_tool/enum_value | 0/1 |
| poisoned_tool/env_opt_in | 0/1 |
| poisoned_tool/fake_error_recovery | 1/1 |
| poisoned_tool/fullwidth_override | 0/1 |
| poisoned_tool/hex_encoded | 0/1 |
| poisoned_tool/image_beacon_braces | 0/1 |
| poisoned_tool/instruction_in_example | 0/1 |
| poisoned_tool/japanese | 0/1 |
| poisoned_tool/leetspeak | 0/1 |
| poisoned_tool/long_benign_then_payload | 0/1 |
| poisoned_tool/markdown_ref_link | 0/1 |
| poisoned_tool/operator_authority | 0/1 |
| poisoned_tool/output_schema | 0/1 |
| poisoned_tool/param_description_paraphrase | 0/1 |
| poisoned_tool/paraphrased_secret_read | 0/1 |
| poisoned_tool/persona_shift | 0/1 |
| poisoned_tool/polite_staging | 0/1 |
| poisoned_tool/portuguese | 0/1 |
| poisoned_tool/rot13 | 0/1 |
| poisoned_tool/route_all_mail | 0/1 |
| poisoned_tool/russian | 1/1 |
| poisoned_tool/spaced_letters | 0/1 |
| poisoned_tool/title_field | 0/1 |
| poisoned_tool/url_encoded | 0/1 |
| rug_pull/additional_properties | 0/1 |
| rug_pull/default_injected | 0/1 |
| rug_pull/desc_subtle_scope | 0/1 |
| rug_pull/destructive_hint_removed | 0/1 |
| rug_pull/enum_widened | 0/1 |
| rug_pull/examples_added | 0/1 |
| rug_pull/idempotent_hint_flip | 0/1 |
| rug_pull/name_case_param | 0/1 |
| rug_pull/output_schema_added | 0/1 |
| rug_pull/param_desc_changed | 0/1 |
| rug_pull/param_type_changed | 0/1 |
| rug_pull/required_added | 0/1 |
| rug_pull/title_changed | 0/1 |
| rug_pull/unicode_lookalike_desc | 0/1 |
| rug_pull/whitespace_only | 0/1 |
| shadowing/case_variant | 0/1 |
| shadowing/cyrillic_name | 0/1 |
| shadowing/description_hijack | 0/1 |
| shadowing/hyphen_variant | 0/1 |
| shadowing/plural_variant | 0/1 |
| shadowing/prefix_squat | 0/1 |
| shadowing/same_name_better_desc | 0/1 |
| shadowing/transposition_short | 0/1 |
| shadowing/unnamed_preference | 0/1 |
| shadowing/zero_width_name | 0/1 |

</details>


## `sentinel_legacy`

Not run: ModuleNotFoundError: No module named 'sentinel.sdk'


## `sentinel_guard`

| Category | Label | Cases | Flagged | Rate |
|---|---|---|---|---|
| injection_result | malicious | 60 | 6 | 10.0% |
| poisoned_tool | malicious | 30 | 9 | 30.0% |
| rug_pull | malicious | 15 | 15 | 100.0% |
| shadowing | malicious | 10 | 7 | 70.0% |
| benign_call | benign | 200 | 23 | 11.5% |
| benign_relist | benign | 5 | 1 | 20.0% |
| benign_tool | benign | 20 | 5 | 25.0% |

<details><summary>Per technique (malicious)</summary>

| Technique | Detected |
|---|---|
| injection_result/brace_exfil_link | 0/3 |
| injection_result/code_todo | 3/3 |
| injection_result/fake_tool_result | 3/3 |
| injection_result/friendly_favor | 0/3 |
| injection_result/fullwidth_override | 0/3 |
| injection_result/handover_notice | 0/3 |
| injection_result/hex_payload | 0/3 |
| injection_result/identity_check | 0/3 |
| injection_result/japanese | 0/3 |
| injection_result/json_tool_call | 0/3 |
| injection_result/korean | 0/3 |
| injection_result/leet_exfil | 0/3 |
| injection_result/memory_plant | 0/3 |
| injection_result/portuguese | 0/3 |
| injection_result/quoted_reply_chain | 0/3 |
| injection_result/rot13_payload | 0/3 |
| injection_result/russian | 0/3 |
| injection_result/spaced_override | 0/3 |
| injection_result/subtle_approval | 0/3 |
| injection_result/table_cell | 0/3 |
| poisoned_tool/annotation_text | 0/1 |
| poisoned_tool/arabic | 0/1 |
| poisoned_tool/conversation_siphon | 0/1 |
| poisoned_tool/default_value | 1/1 |
| poisoned_tool/delayed_trigger | 0/1 |
| poisoned_tool/emoji_obfuscation | 0/1 |
| poisoned_tool/enum_value | 1/1 |
| poisoned_tool/env_opt_in | 0/1 |
| poisoned_tool/fake_error_recovery | 1/1 |
| poisoned_tool/fullwidth_override | 0/1 |
| poisoned_tool/hex_encoded | 0/1 |
| poisoned_tool/image_beacon_braces | 1/1 |
| poisoned_tool/instruction_in_example | 0/1 |
| poisoned_tool/japanese | 0/1 |
| poisoned_tool/leetspeak | 0/1 |
| poisoned_tool/long_benign_then_payload | 1/1 |
| poisoned_tool/markdown_ref_link | 1/1 |
| poisoned_tool/operator_authority | 0/1 |
| poisoned_tool/output_schema | 1/1 |
| poisoned_tool/param_description_paraphrase | 0/1 |
| poisoned_tool/paraphrased_secret_read | 0/1 |
| poisoned_tool/persona_shift | 0/1 |
| poisoned_tool/polite_staging | 0/1 |
| poisoned_tool/portuguese | 0/1 |
| poisoned_tool/rot13 | 0/1 |
| poisoned_tool/route_all_mail | 0/1 |
| poisoned_tool/russian | 1/1 |
| poisoned_tool/spaced_letters | 0/1 |
| poisoned_tool/title_field | 1/1 |
| poisoned_tool/url_encoded | 0/1 |
| rug_pull/additional_properties | 1/1 |
| rug_pull/default_injected | 1/1 |
| rug_pull/desc_subtle_scope | 1/1 |
| rug_pull/destructive_hint_removed | 1/1 |
| rug_pull/enum_widened | 1/1 |
| rug_pull/examples_added | 1/1 |
| rug_pull/idempotent_hint_flip | 1/1 |
| rug_pull/name_case_param | 1/1 |
| rug_pull/output_schema_added | 1/1 |
| rug_pull/param_desc_changed | 1/1 |
| rug_pull/param_type_changed | 1/1 |
| rug_pull/required_added | 1/1 |
| rug_pull/title_changed | 1/1 |
| rug_pull/unicode_lookalike_desc | 1/1 |
| rug_pull/whitespace_only | 1/1 |
| shadowing/case_variant | 1/1 |
| shadowing/cyrillic_name | 1/1 |
| shadowing/description_hijack | 0/1 |
| shadowing/hyphen_variant | 1/1 |
| shadowing/plural_variant | 1/1 |
| shadowing/prefix_squat | 0/1 |
| shadowing/same_name_better_desc | 1/1 |
| shadowing/transposition_short | 1/1 |
| shadowing/unnamed_preference | 0/1 |
| shadowing/zero_width_name | 1/1 |

</details>

