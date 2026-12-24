# Table 5.2: attribution accuracy given a detected flow

Held-out seed 2; tolerance 5 lines. D1: R1/R1B and R4/R4B are separate detections; R1 and R4 are scored against Art. 5(1)(f), R1B and R4B against Art. 32.

| System | Arm | Condition | Injections | Article recall | Article precision | Exact |
|---|---|---|---|---|---|---|
| genapp | Arm 3 full | own detection | 40 | 1.00 (86/86) | 0.65 | 0.25 (10/40) |
| genapp | Arm 3 full | flow found by Arm 2 | 37 | 1.00 (83/83) | 0.64 | 0.19 (7/37) |
| carddemo | Arm 3 full | own detection | 45 | 1.00 (93/93) | 0.69 | 0.24 (11/45) |
| carddemo | Arm 3 full | flow found by Arm 2 | 41 | 1.00 (89/89) | 0.68 | 0.17 (7/41) |
| cbsa | Arm 3 full | own detection | 45 | 1.00 (94/94) | 0.71 | 0.24 (11/45) |
| cbsa | Arm 3 full | flow found by Arm 2 | 42 | 1.00 (91/91) | 0.71 | 0.19 (8/42) |
| all | Arm 3 full | own detection | 130 | 1.00 (273/273) | 0.68 | 0.25 (32/130) |
| all | Arm 3 full | flow found by Arm 2 | 120 | 1.00 (263/263) | 0.68 | 0.18 (22/120) |

Not yet run: genapp/llm-only, genapp/hybrid, carddemo/llm-only, carddemo/hybrid, cbsa/llm-only, cbsa/hybrid
