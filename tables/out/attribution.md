# Table 5.2: attribution accuracy given a detected flow

Held-out seed 2; tolerance 5 lines. D1: R1/R1B and R4/R4B are separate detections; R1 and R4 are scored against Art. 5(1)(f), R1B and R4B against Art. 32.

| System | Arm | Condition | Injections | Article recall | Article precision | Exact |
|---|---|---|---|---|---|---|
| genapp | Arm 1 llm-only | own detection | 38 | 0.68 (51/75) | 0.41 | 0.08 (3/38) |
| genapp | Arm 1 llm-only | flow found by Arm 2 | 37 | 0.54 (45/83) | 0.45 | 0.08 (3/37) |
| genapp | Arm 3 full | own detection | 40 | 1.00 (86/86) | 0.65 | 0.25 (10/40) |
| genapp | Arm 3 full | flow found by Arm 2 | 37 | 1.00 (83/83) | 0.64 | 0.19 (7/37) |
| genapp | Arm 4 hybrid | own detection | 38 | 0.84 (67/80) | 0.40 | 0.05 (2/38) |
| genapp | Arm 4 hybrid | flow found by Arm 2 | 37 | 0.78 (65/83) | 0.42 | 0.05 (2/37) |
| carddemo | Arm 1 llm-only | own detection | 39 | 0.65 (50/77) | 0.38 | 0.08 (3/39) |
| carddemo | Arm 1 llm-only | flow found by Arm 2 | 41 | 0.53 (47/89) | 0.44 | 0.07 (3/41) |
| carddemo | Arm 3 full | own detection | 45 | 1.00 (93/93) | 0.69 | 0.24 (11/45) |
| carddemo | Arm 3 full | flow found by Arm 2 | 41 | 1.00 (89/89) | 0.68 | 0.17 (7/41) |
| carddemo | Arm 4 hybrid | own detection | 45 | 0.90 (84/93) | 0.38 | 0.07 (3/45) |
| carddemo | Arm 4 hybrid | flow found by Arm 2 | 41 | 0.92 (82/89) | 0.40 | 0.07 (3/41) |
| cbsa | Arm 1 llm-only | own detection | 37 | 0.56 (40/71) | 0.43 | 0.19 (7/37) |
| cbsa | Arm 1 llm-only | flow found by Arm 2 | 42 | 0.37 (34/91) | 0.46 | 0.10 (4/42) |
| cbsa | Arm 3 full | own detection | 45 | 1.00 (94/94) | 0.71 | 0.24 (11/45) |
| cbsa | Arm 3 full | flow found by Arm 2 | 42 | 1.00 (91/91) | 0.71 | 0.19 (8/42) |
| cbsa | Arm 4 hybrid | own detection | 43 | 0.82 (74/90) | 0.40 | 0.02 (1/43) |
| cbsa | Arm 4 hybrid | flow found by Arm 2 | 42 | 0.78 (71/91) | 0.40 | 0.02 (1/42) |
| all | Arm 1 llm-only | own detection | 114 | 0.63 (141/223) | 0.40 | 0.11 (13/114) |
| all | Arm 1 llm-only | flow found by Arm 2 | 120 | 0.48 (126/263) | 0.45 | 0.08 (10/120) |
| all | Arm 3 full | own detection | 130 | 1.00 (273/273) | 0.68 | 0.25 (32/130) |
| all | Arm 3 full | flow found by Arm 2 | 120 | 1.00 (263/263) | 0.68 | 0.18 (22/120) |
| all | Arm 4 hybrid | own detection | 126 | 0.86 (225/263) | 0.39 | 0.05 (6/126) |
| all | Arm 4 hybrid | flow found by Arm 2 | 120 | 0.83 (218/263) | 0.41 | 0.05 (6/120) |
